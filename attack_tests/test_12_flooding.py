"""
TEST 12 - REQUEST FLOODING (rate limiting)

Sends invalid-signature requests from this machine at several rates for 10 s each.
The server allows 20 req/s per IP (burst 40) and answers extra requests with 429.
Expected: at 10 req/s nothing is limited; at 25 and 50 req/s part of the traffic gets 429,
and the server stays responsive. During the flood, check that the REAL ESP32 (other IP)
still shows as online on the dashboards - take a screenshot for the paper.

    python3 test_12_flooding.py            (rates 10, 25, 50 req/s)
"""
import statistics
import sys
import threading
import time
from collections import Counter

import requests

from common import TRUSTED_SENSOR_ID, current_timestamp, new_nonce
from mediguard_config import API_URL

RATES = [int(r) for r in sys.argv[1:]] or [10, 25, 50]
DURATION = 10


def bad_payload():
    return {"sensor_id": TRUSTED_SENSOR_ID, "temperature": 5.4, "humidity": 48.0,
            "timestamp": current_timestamp(), "nonce": new_nonce(), "signature": "0" * 64}


def run_rate(rate):
    results, lock = [], threading.Lock()

    def one():
        t0 = time.perf_counter()
        try:
            code = requests.post(API_URL, json=bad_payload(), timeout=5).status_code
        except requests.RequestException:
            code = None
        with lock:
            results.append((code, (time.perf_counter() - t0) * 1000))

    threads, start = [], time.perf_counter()
    for i in range(rate * DURATION):
        delay = start + i / rate - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        th = threading.Thread(target=one)
        th.start()
        threads.append(th)
    for th in threads:
        th.join()
    codes = Counter(c for c, _ in results)
    lat = sorted(ms for c, ms in results if c is not None)
    p95 = lat[int(0.95 * (len(lat) - 1))] if lat else float("nan")
    print(f"{rate:4d} req/s: sent {len(results)} | 401 rejected {codes.get(401, 0)} | "
          f"429 rate-limited {codes.get(429, 0)} | no answer {codes.get(None, 0)} | "
          f"median {statistics.median(lat) if lat else float('nan'):.1f} ms, P95 {p95:.1f} ms")


if __name__ == "__main__":
    print("=" * 60)
    print("MEDIGUARD AI - TEST 12 - REQUEST FLOODING / RATE LIMITING")
    print(f"Target: {API_URL}   Duration per rate: {DURATION} s")
    print("=" * 60)
    for r in RATES:
        run_rate(r)
        time.sleep(5)   # let the bucket refill before the next rate
