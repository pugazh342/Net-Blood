"""Simple Phase 5 load/smoke test for the API (no external deps)."""
from __future__ import annotations

import argparse
import json
import statistics
import time
import urllib.request

PAYLOAD = {"flow_id":"load","features":[0.0]*54,"src_ip":"203.0.113.9","dst_ip":"10.0.0.5","src_port":1234,"dst_port":80,"protocol":"TCP"}


def call(url: str, payload: dict) -> float:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type":"application/json"})
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=10) as r:
        r.read()
    return (time.perf_counter() - t0) * 1000


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--url', default='http://127.0.0.1:8000/api/predict')
    ap.add_argument('--n', type=int, default=100)
    args = ap.parse_args()
    times = [call(args.url, {**PAYLOAD, 'flow_id': f'load-{i}'}) for i in range(args.n)]
    print(json.dumps({'count': len(times), 'p50_ms': round(statistics.median(times),2), 'p95_ms': round(sorted(times)[int(len(times)*0.95)-1],2), 'max_ms': round(max(times),2)}, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
