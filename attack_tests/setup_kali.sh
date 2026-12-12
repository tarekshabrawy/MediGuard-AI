#!/usr/bin/env bash
# MediGuard AI - one-time setup on the Kali attacker machine
set -e
cd "$(dirname "$0")"
echo "=== MediGuard AI attack harness setup ==="

# 1) Python + requests
if ! python3 -c "import requests" 2>/dev/null; then
  echo "[*] Installing python3-requests..."
  sudo apt-get update -qq && sudo apt-get install -y python3-requests
fi
echo "[+] Python and requests are ready."

# 2) Settings
read -rp "Server IP (local network, e.g. 192.168.100.23): " SERVER_IP
read -rsp "HMAC secret (MEDIGUARD_HMAC_SECRET from the server .env, input hidden): " SECRET; echo
cat > .env <<EOT
MEDIGUARD_HMAC_SECRET=${SECRET}
MEDIGUARD_API_URL=http://${SERVER_IP}:5000/api/sensor_reading
EOT
chmod 600 .env
echo "[+] Saved settings to .env"

# 3) Connectivity check
echo "[*] Checking the server at http://${SERVER_IP}:5000 ..."
if curl -s -o /dev/null -w "%{http_code}" --max-time 5 "http://${SERVER_IP}:5000/" | grep -qE "200|302"; then
  echo "[+] Server reachable. Setup complete. Next: ./run_tests.sh local"
else
  echo "[!] Cannot reach the server. Check: same Wi-Fi, server running (python app.py),"
  echo "    Windows Firewall allows port 5000, and Kali VM uses a Bridged network adapter."
fi
