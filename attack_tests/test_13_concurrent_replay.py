"""
TEST 13 - CONCURRENT REPLAY

Sends N identical copies of one valid signed reading at the same time.
Expected: exactly ONE is accepted (200) and all others are rejected as replay (401).

    python3 test_13_concurrent_replay.py        (3 rounds x 20 copies)
"""
import sys
import threading
import time
from collections import Counter

import requests

from common import make_authenticated_payload
from mediguard_config import API_URL

COPIES = int(sys.argv[1]) if len(sys.argv) > 1 else 20
ROUNDS = 3

if __name__ == "__main__":
    print("=" * 60)
    print("MEDIGUARD AI - TEST 13 - CONCURRENT REPLAY")
    print(f"Target: {API_URL}   {ROUNDS} rounds x {COPIES} parallel copies")
    print("=" * 60)
    all_ok = True
    for rnd in range(1, ROUNDS + 1):
        payload, codes = make_authenticated_payload(), []
        barrier = threading.Barrier(COPIES)

        def send():
            barrier.wait()
            try:
                codes.append(requests.post(API_URL, json=payload, timeout=20).status_code)
            except requests.RequestException:
                codes.append(None)

        ts = [threading.Thread(target=send) for _ in range(COPIES)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        c = Counter(codes)
        ok = c.get(200, 0) == 1 and c.get(401, 0) == COPIES - 1
        all_ok &= ok
        time.sleep(3)  # let the server's rate-limit bucket refill between rounds
        print(f"Round {rnd}: accepted(200)={c.get(200,0)}  replay-rejected(401)={c.get(401,0)}  other={COPIES-c.get(200,0)-c.get(401,0)}  -> {'PASS' if ok else 'UNEXPECTED'}")
    print(f"RESULT: {'PASS' if all_ok else 'UNEXPECTED RESULT'}")
