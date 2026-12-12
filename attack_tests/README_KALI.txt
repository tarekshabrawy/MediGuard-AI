MediGuard AI - attack tests from Kali

1. Copy this folder to Kali and open a terminal in it.
2. One-time setup (asks for the server IP and the HMAC secret):
       chmod +x setup_kali.sh run_tests.sh
       ./setup_kali.sh
   The HMAC secret is the MEDIGUARD_HMAC_SECRET value from the server's .env
   file. Get it from the server operator over a private channel; never commit it.
3. Local network test (server must be running: python app.py):
       ./run_tests.sh local          (full suite in a few seconds)
       ./run_tests.sh local step     (pauses before each test for screenshots)
4. VPN test (connect Kali to the VPN first):
       ./run_tests.sh vpn <SERVER-VPN-IP>        (or add: step)
5. Send results_local.txt and results_vpn.txt in the chat.

The harness contains 13 test scripts:
  T1  (test_01)  valid HMAC reading (reference)
  T2  (test_02)  missing security fields
  T3  (test_03)  invalid HMAC signature
  T4  (test_04)  replay attack
  T5  (test_05)  message tampering after signing
  T6  (test_06)  unknown sensor ID
  T7  (test_07)  malformed JSON
  T8  (test_08)  impossible sensor values
  T9  (test_09)  old timestamp
  T10 (test_10)  repeated invalid requests
  T11 (test_11)  response-time measurement
  T12 (test_12)  request flooding / rate limiting
  T13 (test_13)  concurrent replay
T14 (isolated-sensor rejection) is performed from the SOC Dashboard, not a script:
isolate the sensor, send one valid reading, confirm HTTP 403, then restore.
