#!/usr/bin/env python3
"""High-concurrency short-connection stress tester for hairpin-proxy (2000+ conn/s).

Sends raw HTTP/1.1 `Connection: close` requests over fresh TCP connections using
asyncio workers, reports throughput / latency percentiles / error rate, and
optionally samples the target proxy process RSS memory (MB) to detect leaks.

Usage (Windows, while hairpin-proxy.exe is running with --match-exe python.exe):
    python scripts/stress_test.py --url http://<NON_LOOPBACK_TARGET_IP>:8080/ \
        --concurrency 128 --duration 30 --monitor-proc hairpin-proxy.exe
"""

import argparse
import asyncio
import math
import subprocess
import sys
import time
from urllib.parse import urlparse


def sample_windows_process_mem_kb(proc_name: str) -> list[int]:
    """Samples Working Set (KB) for matching Windows processes via tasklist."""
    if sys.platform != "win32":
        return []
    try:
        out = subprocess.check_output(
            ["tasklist", "/FI", f"IMAGENAME eq {proc_name}", "/FO", "CSV", "/NH"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except Exception:
        return []
    values = []
    for line in out.strip().splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 5:
            digits = "".join(ch for ch in parts[4] if ch.isdigit())
            if digits:
                values.append(int(digits))
    return values


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(len(sorted_vals) * pct / 100.0) - 1))
    return sorted_vals[idx]


async def worker(
    host: str,
    port: int,
    request_bytes: bytes,
    deadline: float,
    timeout: float,
    latencies_ms: list[float],
    counters: dict[str, int],
) -> None:
    while time.perf_counter() < deadline:
        t0 = time.perf_counter()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            writer.write(request_bytes)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            resp = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            if resp.startswith(b"HTTP/"):
                counters["ok"] += 1
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            else:
                counters["bad_resp"] += 1
        except Exception:
            counters["errors"] += 1
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass


async def monitor_memory(proc_name: str, deadline: float, samples: list[tuple[float, float]]) -> None:
    t0 = time.perf_counter()
    while time.perf_counter() < deadline:
        kb_list = await asyncio.to_thread(sample_windows_process_mem_kb, proc_name)
        if kb_list:
            samples.append((time.perf_counter() - t0, sum(kb_list) / 1024.0))
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            break
        await asyncio.sleep(min(2.0, remaining))


async def run_stress(args: argparse.Namespace) -> int:
    parsed = urlparse(args.url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if not host or parsed.scheme != "http":
        print("Error: please specify an http:// URL (e.g. http://192.168.1.20:8080/)", file=sys.stderr)
        return 2

    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Connection: close\r\n"
        f"User-Agent: hairpin-stress/1.0\r\n\r\n"
    ).encode("ascii")

    latencies_ms: list[float] = []
    counters = {"ok": 0, "errors": 0, "bad_resp": 0}
    mem_samples: list[tuple[float, float]] = []

    t_start = time.perf_counter()
    deadline = t_start + args.duration

    worker_tasks = [
        asyncio.create_task(worker(host, port, req, deadline, args.timeout, latencies_ms, counters))
        for _ in range(args.concurrency)
    ]
    monitor_task = (
        asyncio.create_task(monitor_memory(args.monitor_proc, deadline, mem_samples))
        if args.monitor_proc
        else None
    )

    await asyncio.gather(*worker_tasks)
    elapsed = max(time.perf_counter() - t_start, 1e-6)
    if monitor_task is not None:
        await monitor_task

    total = counters["ok"] + counters["errors"] + counters["bad_resp"]
    qps = counters["ok"] / elapsed
    err_rate = ((counters["errors"] + counters["bad_resp"]) / total * 100.0) if total else 0.0
    latencies_ms.sort()

    print("=== hairpin-proxy Short-Connection Stress Test Result ===")
    print(f"Target       : {args.url}")
    print(f"Concurrency  : {args.concurrency} workers | Duration: {elapsed:.2f}s")
    print(f"Succeeded    : {counters['ok']} | Errors: {counters['errors']} | BadResp: {counters['bad_resp']} (err={err_rate:.2f}%)")
    print(f"Throughput   : {qps:.1f} short-conn/s")
    print(
        f"Latency (ms) : P50={percentile(latencies_ms, 50):.2f} | "
        f"P95={percentile(latencies_ms, 95):.2f} | P99={percentile(latencies_ms, 99):.2f}"
    )

    if mem_samples:
        first_mb = mem_samples[0][1]
        peak_mb = max(m for _, m in mem_samples)
        last_mb = mem_samples[-1][1]
        print(
            f"Memory ({args.monitor_proc}): start={first_mb:.1f} MB | "
            f"peak={peak_mb:.1f} MB | end={last_mb:.1f} MB | delta={last_mb - first_mb:+.1f} MB"
        )

    return 0 if counters["ok"] > 0 and err_rate < 1.0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="2000+ conn/s short-connection stress tester for hairpin-proxy")
    parser.add_argument("--url", required=True, help="Target HTTP URL (use a non-loopback IP so WinpkFilter intercepts)")
    parser.add_argument("--concurrency", type=int, default=128, help="Concurrent short-connection workers (default: 128)")
    parser.add_argument("--duration", type=float, default=30.0, help="Test duration in seconds (default: 30)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-connection timeout in seconds (default: 5)")
    parser.add_argument("--monitor-proc", default="hairpin-proxy.exe", help="Windows process name to sample memory")
    args = parser.parse_args()
    return asyncio.run(run_stress(args))


if __name__ == "__main__":
    raise SystemExit(main())
