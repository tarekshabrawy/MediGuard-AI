#!/usr/bin/env bash
# MediGuard AI - run the full attack suite and save results for the paper
#   ./run_tests.sh local                 -> results_local.txt
#   ./run_tests.sh vpn <SERVER-VPN-IP>   -> results_vpn.txt
#   add "step" at the end to pause before each test, e.g.
#   ./run_tests.sh local step     or     ./run_tests.sh vpn 100.x.y.z step
cd "$(dirname "$0")"
MODE="${1:-local}"
for a in "$@"; do [ "$a" = "step" ] && export MEDIGUARD_STEP=1; done
if [ "$MODE" = "vpn" ]; then
  if [ -z "$2" ] || [ "$2" = "step" ]; then echo "Usage: ./run_tests.sh vpn <SERVER-VPN-IP>"; exit 1; fi
  export MEDIGUARD_API_URL="http://$2:5000/api/sensor_reading"
fi
OUT="results_${MODE}.txt"
TARGET="${MEDIGUARD_API_URL:-$(grep '^MEDIGUARD_API_URL=' .env | cut -d= -f2-)}"
{
  echo "MediGuard AI security test results ($MODE)"
  echo "Date:        $(date '+%Y-%m-%d %H:%M:%S %Z')"
  echo "Attacker:    $(hostname) / $(uname -sr)"
  echo "Attacker IP: $(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')"
  echo "Target:      $TARGET"
  echo "============================================================"
  python3 run_all_tests.py < /dev/tty
  echo
  python3 test_11_response_time.py 100
  echo
  python3 test_13_concurrent_replay.py 20
  echo
  python3 test_12_flooding.py 10 25 50
} 2>&1 | tee "$OUT"
echo
echo "[+] Saved to $OUT  -> send this file in the chat."
