#!/usr/bin/env python3
"""
Asynchronous TCP port scanner.

Usage examples:
  python3 port_scanner.py                 # scan localhost ports 1-1024
  python3 port_scanner.py -H 192.168.1.10 -p 22,80,443
  python3 port_scanner.py -H example.com -r 1-65535 -c 500 -t 0.5 --json

Notes:
- This performs TCP connect scans (SYN/ACK detection via a full TCP connect).
- UDP scanning is not implemented (requires different handling and often elevated privileges).
- Be responsible: scanning systems you don't own or have permission to scan may be illegal.
"""

import argparse
import asyncio
import socket
import sys
import json
from typing import List, Tuple, Optional

DEFAULT_START_PORT = 1
DEFAULT_END_PORT = 65535

def parse_ports(portspec: Optional[str], start: int, end: int) -> List[int]:
    """
    Parse a portspec like "22,80,8000-8010" or None -> use range start-end
    """
    if not portspec:
        return list(range(start, end + 1))
    out = set()
    for part in portspec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            a = int(a)
            b = int(b)
            if a > b:
                a, b = b, a
            out.update(range(a, b + 1))
        else:
            out.add(int(part))
    return sorted(p for p in out if 0 < p <= 65535)

async def try_connect(host: str, port: int, timeout: float) -> bool:
    """
    Try to open a TCP connection to host:port using asyncio.open_connection.
    Returns True if connection succeeds (port open), False otherwise.
    """
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return False
    except Exception:
        return False

async def scan_worker(host: str, ports: List[int], timeout: float, sem: asyncio.Semaphore, results: List[Tuple[int, bool]], verbose: bool):
    for port in ports:
        async with sem:
            if verbose:
                print(f"Scanning {host}:{port} ...", flush=True)
            is_open = await try_connect(host, port, timeout)
            results.append((port, is_open))
            if verbose and is_open:
                print(f"  OPEN {host}:{port}", flush=True)

def chunkify(lst: List[int], n: int) -> List[List[int]]:
    """Split list into n roughly equal chunks (for concurrent tasks)."""
    if n <= 1:
        return [lst]
    chunks = [[] for _ in range(n)]
    for i, val in enumerate(lst):
        chunks[i % n].append(val)
    return [c for c in chunks if c]

def resolve_host(hostname: str) -> str:
    """Resolve hostname to an IP string. Prefer IPv4."""
    try:
        # prefer IPv4
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                info = socket.getaddrinfo(hostname, None, family=family, type=socket.SOCK_STREAM)
                if info:
                    addr = info[0][4][0]
                    return addr
            except socket.gaierror:
                continue
    except Exception:
        pass
    # fallback to the raw hostname (let asyncio resolve)
    return hostname

async def main_async(args):
    target = args.host
    ip = resolve_host(target)
    ports = parse_ports(args.ports, args.start, args.end)
    if not ports:
        print("No ports to scan (check your range/ports specification).", file=sys.stderr)
        return 1

    concurrency = max(1, args.concurrency)
    sem = asyncio.Semaphore(concurrency)
    results = []
    # split ports into N tasks to reduce per-port semaphore overhead
    num_workers = min(concurrency, len(ports))
    chunks = chunkify(ports, num_workers)

    tasks = []
    for ch in chunks:
        tasks.append(asyncio.create_task(scan_worker(ip, ch, args.timeout, sem, results, args.verbose)))

    try:
        await asyncio.gather(*tasks)
    except asyncio.CancelledError:
        pass

    # sort results by port
    results.sort(key=lambda x: x[0])
    open_ports = []
    for port, is_open in results:
        if is_open:
            try:
                svc = socket.getservbyport(port)
            except OSError:
                svc = ""
            open_ports.append({"port": port, "service": svc})

    if args.json:
        out = {
            "target": target,
            "resolved_ip": ip,
            "scanned_ports_count": len(ports),
            "open_ports": open_ports
        }
        print(json.dumps(out, indent=2))
    else:
        print(f"Scan results for {target} (resolved: {ip})")
        print(f"Scanned {len(ports)} ports with concurrency={concurrency}, timeout={args.timeout}s")
        if open_ports:
            print("Open TCP ports:")
            for e in open_ports:
                svc = f" ({e['service']})" if e['service'] else ""
                print(f"  - {e['port']}{svc}")
        else:
            print("No open TCP ports detected in the scanned range.")

    return 0

def build_arg_parser():
    p = argparse.ArgumentParser(description="Async TCP port scanner (connect scan)")
    p.add_argument("-H", "--host", dest="host", default="127.0.0.1",
                   help="Target host to scan (default: localhost)")
    p.add_argument("-p", "--ports", dest="ports", help="Ports list or ranges like 22,80,8000-8100 (default: 1-1024)")
    p.add_argument("-r", "--range", dest="range_vals", help="Deprecated: use --start and --end instead", nargs=2)
    p.add_argument("--start", dest="start", type=int, default=DEFAULT_START_PORT, help=f"Start port (default {DEFAULT_START_PORT})")
    p.add_argument("--end", dest="end", type=int, default=DEFAULT_END_PORT, help=f"End port (default {DEFAULT_END_PORT})")
    p.add_argument("-c", "--concurrency", dest="concurrency", type=int, default=200, help="Number of concurrent connections (default 200)")
    p.add_argument("-t", "--timeout", dest="timeout", type=float, default=1.0, help="Timeout seconds per port (default 1.0)")
    p.add_argument("-j", "--json", dest="json", action="store_true", help="Print machine-readable JSON output")
    p.add_argument("-v", "--verbose", dest="verbose", action="store_true", help="Verbose progress output")
    return p

def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    p = build_arg_parser()
    args = p.parse_args(argv)

    # deprecated range vals
    if args.range_vals:
        try:
            args.start = int(args.range_vals[0])
            args.end = int(args.range_vals[1])
        except Exception:
            print("Invalid --range values", file=sys.stderr)
            return 2

    # sanity
    if args.start < 1 or args.start > 65535 or args.end < 1 or args.end > 65535:
        print("Port numbers must be between 1 and 65535", file=sys.stderr)
        return 2
    if args.start > args.end and not args.ports:
        print("Start port must be <= end port (or provide --ports list)", file=sys.stderr)
        return 2

    try:
        return asyncio.run(main_async(args))
    except KeyboardInterrupt:
        print("\nScan cancelled by user.", file=sys.stderr)
        return 130

if __name__ == "__main__":

    sys.exit(main())
