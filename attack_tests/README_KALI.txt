MediGuard AI - attack tests from Kali

1. Copy this folder to Kali and open a terminal in it.
2. One-time setup (asks for the server IP and the HMAC secret):
       chmod +x setup_kali.sh run_tests.sh
       ./setup_kali.sh
   The HMAC secret is the MEDIGUARD_HMAC_SECRET line in SETUP_ENV_VALUES.txt
   on the server PC.
3. Local network test (server must be running: python app.py):
       ./run_tests.sh local          (all 10 tests in a few seconds)
       ./run_tests.sh local step     (pauses before each test for screenshots)
4. VPN test (connect Kali to the VPN first):
       ./run_tests.sh vpn <SERVER-VPN-IP>        (or add: step)
5. Send results_local.txt and results_vpn.txt in the chat.

Tip: after test 03 (invalid HMAC), screenshot the SOC Dashboard on the server
for the paper (soc_dashboard.png).

NEW TESTS (added after the review)
  test_13_concurrent_replay.py  20 identical signed copies at once -> expect 1 accepted, 19 rejected (x3 rounds)
  test_12_flooding.py           invalid requests at 10/25/50 req/s for 10 s each; the server should answer 429
                                above 20 req/s. Screenshot the dashboard during it: the real ESP32 must stay online.
  test_11 now also prints median and P95.
All three run automatically at the end of ./run_tests.sh and are saved in results_<mode>.txt.
