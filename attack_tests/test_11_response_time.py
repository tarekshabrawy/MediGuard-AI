"""
TEST 11 - RESPONSE TIME (for the paper's round-trip-time table)

Sends N valid signed readings and N invalid-signature requests and reports the
average round-trip time in milliseconds. Run it once on the local network and
once over the VPN:

    py test_11_response_time.py            (default N = 100)
    py test_11_response_time.py 50
"""
import statistics
import sys
import time

import requests

from common import TRUSTED_SENSOR_ID, current_timestamp, make_authenticated_payload, new_nonce
from mediguard_config import API_URL


def measure(make_payload, n, expected_code):
    times, wrong = [], 0
    for _ in range(n):
        payload = make_payload()
        start = time.perf_counter()
        try:
            response = requests.post(API_URL, json=payload, timeout=10)
            code = response.status_code
        except requests.RequestException:
            code = None
        times.append((time.perf_counter() - start) * 1000)
        if code != expected_code:
            wrong += 1
        time.sleep(0.1)  # stay under the server rate limit (20 req/s)
    return times, wrong


def invalid_payload():
    return {
        "sensor_id": TRUSTED_SENSOR_ID,
        "temperature": 5.4,
        "humidity": 48.0,
        "timestamp": current_timestamp(),
        "nonce": new_nonce(),
        "signature": "invalid-response-time-test",
    }


def report(label, times, wrong):
    srt = sorted(times)
    p95 = srt[int(0.95 * (len(srt) - 1))]
    print(f"{label}: n {len(times)}, mean {statistics.mean(times):.1f} ms, "
          f"SD {statistics.stdev(times):.1f} ms, median {statistics.median(times):.1f} ms, "
          f"P95 {p95:.1f} ms, min {min(times):.1f} ms, max {max(times):.1f} ms, "
          f"unexpected status codes: {wrong}")


def run():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 100
    print("=" * 60)
    print("MEDIGUARD AI - TEST 11 - RESPONSE TIME")
    print(f"Target: {API_URL}   Requests per case: {n}")
    print("=" * 60)
    valid_times, valid_wrong = measure(make_authenticated_payload, n, 200)
    report("Accepted (valid HMAC)  ", valid_times, valid_wrong)
    invalid_times, invalid_wrong = measure(invalid_payload, n, 401)
    report("Rejected (invalid HMAC)", invalid_times, invalid_wrong)
    print("\nNote: the valid readings are real accepted readings and will appear on the dashboards.")


if __name__ == "__main__":
    run()
