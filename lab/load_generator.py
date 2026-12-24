"""
lab/load_generator.py -- Bounded benign HTTP load generator for isolated lab testing.

SAFETY SAFEGUARDS (enforced in code):
  - Refuses any URL whose host is not loopback (127.0.0.1, ::1, localhost) or
    RFC1918 private lab address.
  - Hard caps on total requests (MAX_REQUESTS = 500), duration (MAX_DURATION_S = 15.0),
    and concurrency (MAX_CONCURRENCY = 10).
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import time
import urllib.request
from urllib.parse import urlparse


def is_private_or_loopback_host(host: str) -> bool:
    """Return True ONLY for loopback or RFC1918/ULA private addresses."""
    h = (host or '').strip().lower()
    if h in ('localhost', '127.0.0.1', '::1'):
        return True
    try:
        addr = ipaddress.ip_address(h)
        return addr.is_loopback or addr.is_private
    except ValueError:
        return False

MAX_REQUESTS = 500
MAX_DURATION_S = 15.0
MAX_CONCURRENCY = 10


def validate_lab_target(url: str) -> str:
    """Validate URL is HTTP(S) and targets loopback/private lab IP only."""
    parsed = urlparse(url)
    if parsed.scheme not in ('http', 'https'):
        raise ValueError(f"Unsupported scheme: {parsed.scheme!r}")
    host = parsed.hostname or ''
    if not is_private_or_loopback_host(host):
        raise ValueError(
            f"Refusing non-lab target {host!r}: load_generator only targets "
            "127.0.0.1 / ::1 / private lab addresses."
        )
    return url


def run_bounded_load(
    url: str,
    total_requests: int = 20,
    concurrency: int = 4,
    max_duration_s: float = 5.0,
) -> dict:
    """Send bounded benign GET requests to an owned local/lab server."""
    validate_lab_target(url)
    total = max(1, min(int(total_requests), MAX_REQUESTS))
    conc = max(1, min(int(concurrency), MAX_CONCURRENCY))
    dur_cap = max(0.5, min(float(max_duration_s), MAX_DURATION_S))

    t0 = time.monotonic()
    ok = 0
    err = 0
    latencies: list[float] = []

    def _one_get(_idx: int) -> tuple[bool, float]:
        if time.monotonic() - t0 >= dur_cap:
            return False, 0.0
        s = time.perf_counter()
        try:
            with urllib.request.urlopen(url, timeout=2.0) as r:
                r.read(128)
            return True, (time.perf_counter() - s) * 1000.0
        except Exception:
            return False, (time.perf_counter() - s) * 1000.0

    with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as pool:
        for success, lat in pool.map(_one_get, range(total)):
            if lat > 0.0:
                latencies.append(lat)
            if success:
                ok += 1
            else:
                err += 1

    elapsed = max(time.monotonic() - t0, 1e-4)
    return {
        'target': url,
        'sent': ok + err,
        'ok': ok,
        'errors': err,
        'elapsed_seconds': round(elapsed, 4),
        'achieved_rps': round((ok + err) / elapsed, 2),
        'mean_latency_ms': round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
    }


def _validate_lab_host(host: str) -> str:
    if not is_private_or_loopback_host(host):
        raise ValueError(
            f"Refusing non-lab host {host!r}: only loopback and RFC1918 private lab targets are allowed."
        )
    return host


def run_connection_burst(
    host: str,
    port: int,
    count: int = 40,
    max_duration_s: float = 10.0,
) -> dict:
    """
    Open bounded short-lived TCP connections to a loopback/private lab host:port.
    Hard-capped at MAX_REQUESTS and MAX_DURATION_S.
    """
    import socket

    _validate_lab_host(host)
    cap = max(1, min(int(count), MAX_REQUESTS))
    dur_cap = max(0.5, min(float(max_duration_s), MAX_DURATION_S))
    t0 = time.monotonic()
    opened = 0
    failed = 0
    for _ in range(cap):
        if time.monotonic() - t0 >= dur_cap:
            break
        try:
            with socket.create_connection((host, int(port)), timeout=0.5):
                opened += 1
        except OSError:
            failed += 1
    elapsed = max(time.monotonic() - t0, 1e-4)
    return {
        'scenario': 'connection_burst',
        'target': f'{host}:{port}',
        'attempted': opened + failed,
        'opened': opened,
        'failed': failed,
        'elapsed_seconds': round(elapsed, 4),
    }


def run_many_destinations(
    targets: list[tuple[str, int]],
    count_per_target: int = 2,
    max_duration_s: float = 10.0,
) -> dict:
    """
    Connect to multiple loopback/private lab (host, port) targets (bounded).
    Refuses the entire batch if ANY target is non-loopback and non-private.
    """
    import socket

    for host, _port in targets:
        _validate_lab_host(host)

    per_t = max(1, min(int(count_per_target), 20))
    dur_cap = max(0.5, min(float(max_duration_s), MAX_DURATION_S))
    t0 = time.monotonic()
    attempted = 0
    opened = 0
    failed = 0

    for host, port in targets:
        for _ in range(per_t):
            if attempted >= MAX_REQUESTS or (time.monotonic() - t0) >= dur_cap:
                break
            attempted += 1
            try:
                with socket.create_connection((host, int(port)), timeout=0.3):
                    opened += 1
            except OSError:
                failed += 1
    elapsed = max(time.monotonic() - t0, 1e-4)
    return {
        'scenario': 'many_destinations',
        'targets_count': len(targets),
        'attempted': attempted,
        'opened': opened,
        'failed': failed,
        'elapsed_seconds': round(elapsed, 4),
    }
