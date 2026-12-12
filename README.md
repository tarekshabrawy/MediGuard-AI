# MediGuard AI

**Secure IoT monitoring for medical cold storage, with machine-learning sensor
anomaly detection and a tamper-evident audit log.**

An ESP32 node measures temperature and humidity and signs every reading with
HMAC-SHA-256. A Flask backend rejects anything that is not authentic, fresh and
well-formed, classifies the storage condition, checks the sensor's behaviour
with a trained model, and shows the results on two role-separated dashboards:
a **Doctor Dashboard** (environment only) and a **SOC Dashboard** (security
events, live request log, residual risk matrix, isolate/restore). Every event is
written to a SHA-256 hash chain whose newest entry is anchored in an
HMAC-signed file.

> Research prototype (proof of concept) accompanying the paper *"Secure
> IoT-Based Medical Cold-Storage Monitoring with Machine-Learning-Based Sensor
> Anomaly Detection and Tamper-Evident Auditing"*. It is not a certified
> medical device.

---

## How it works

```
 ESP32 + DS18B20 + DHT22                 Flask backend (app.py)                     Dashboards
 ------------------------    HTTP POST   -------------------------------------     ----------------
 read sensors every 2 s   ─────────────▶ 0. per-IP rate limit (20 req/s) → 429      Doctor: condition,
 sign + send every 5 s       JSON +      1. JSON / fields / nonce format → 400        risk, action
 HMAC-SHA-256 over           signature   2. known sensor ID              → 401
 id|T|H|timestamp|nonce                  3. timestamp within ±60 s       → 401      SOC: request log,
                                         4. constant-time HMAC check     → 401        risk matrix,
                                         5. atomic nonce claim (replay)  → 401        isolate/restore
                                         6. physical plausibility        → 400
                                         7. sensor isolated by SOC?      → 403
                                         ────────── accepted (200) ──────────
                                         condition model + anomaly model
                                         logs.csv + hash-chained secure_logs.db
                                         + signed audit_anchor.json
```

Attacks are stopped by the **deterministic checks** above. Machine learning is
used only to classify the environment and to detect abnormal **sensor
behaviour** (spikes, drift, stuck or noisy values); it is not a network
intrusion detection system.

## Results (from the paper)

| Experiment | Result |
|---|---|
| 14 attack/robustness tests from a Kali laptop (local network) | all attacks rejected with the expected HTTP code, nothing accepted |
| Concurrent replay (20 identical signed copies, 3 rounds) | exactly 1 accepted per round |
| Flooding at 50 req/s | 235 / 500 requests rate-limited (HTTP 429), server responsive |
| Audit-log tampering A1–A6 | A1–A5 detected; A6 (rolling back DB **and** anchor) not detected, a stated limitation |
| Sensor-anomaly detection, known types | Random Forest F1 0.979 (ROC-AUC 0.996) vs. Isolation Forest F1 0.251 |
| Unseen sensor (leave-one-sensor-out) | mean F1 0.947 ± 0.046 |
| Withheld anomaly type | spikes/drift/impossible values still detected; stuck and noisy readings missed |
| HMAC-SHA-256 on the ESP32 | 360 ± 8 µs per reading |

Raw numbers: `evaluation_results/review_experiments.json`, `evaluation_results/audit_tamper_results.txt`.

---

## Repository layout

```
app.py                     Flask backend: validation pipeline, dashboards, audit log
train_model.py             trains condition_model.pkl and anomaly_model.pkl
review_experiments.py      full ML evaluation for the paper (E1, E2, E3, metrics, curves)
make_charts.py             paper figures from evaluation_results/review_experiments.json
condition_model.pkl        trained models used by app.py
anomaly_model.pkl, anomaly_feature_columns.pkl
templates/, static/        dashboard HTML and CSS
firmware/temphum_logger/   ESP32 Arduino sketch (+ secrets.example.h)
attack_tests/              attack harness T1–T13 (run from Kali or any Linux machine)
tools/make_secrets.py      generates .env secrets and dashboard password hashes
tools/audit_tamper_test.py audit-log tampering experiments A0–A6 (works on copies)
evaluation_results/        results used in the paper
wokwi/                     Wokwi simulation diagram of the circuit
.env.example               configuration template (copy to .env)
```

Runtime files created by the server (`logs.csv`, `secure_logs.db`,
`audit_anchor.json`, `nonce_store.db`, `data/devices.csv`, …) are not in the
repository.

---

## Setup

Requirements: Python 3.10+, Arduino IDE 2 with the ESP32 board package
(libraries: OneWire, DallasTemperature, DHT sensor library, Adafruit SSD1306,
Adafruit GFX, RTClib).

### 1. Backend (Windows PowerShell)

```powershell
git clone https://github.com/tarekshabrawy/MediGuard-AI.git
cd MediGuard-AI
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python tools/make_secrets.py        # prints the values for .env
copy .env.example .env              # then paste the values into .env
python app.py                       # http://<your-ip>:5000
```

On Linux/macOS use `source venv/bin/activate` and `cp` instead of `copy`.
If other devices cannot reach the server, allow Python / port 5000 in the
firewall and set the Wi-Fi network to *Private*.

### 2. ESP32 node

1. Copy `firmware/temphum_logger/secrets.example.h` to `secrets.h` and fill in
   your Wi-Fi name, password and the **same** `MEDIGUARD_HMAC_SECRET` as in `.env`.
2. In `temphum_logger.ino`, set `SERVER_BASE_URL` to your PC's IP
   (`ipconfig` → IPv4 address), e.g. `http://192.168.1.10:5000`.
3. Upload. The Serial Monitor (115200 baud) should show `HTTP CODE: 200`.

| Part | Pin |
|---|---|
| DS18B20 (4.7 kΩ pull-up) | GPIO 13 |
| DHT22 | GPIO 26 |
| SSD1306 OLED + DS3231 RTC (I²C) | SDA 21, SCL 22 |
| LEDs green / yellow / orange / red / blue | GPIO 16 / 17 / 18 / 19 / 23 |

### 3. Retrain the models (optional)

Download `Preprocessed.zip` from
[Zenodo record 15130001](https://zenodo.org/records/15130001), extract it to
`data/zenodo_cold_storage/Preprocessed/`, then:

```powershell
python train_model.py          # retrains the models used by app.py
python review_experiments.py   # paper evaluation (about 15 min)
python make_charts.py          # figures in figures/
```

---

## Reproducing the security tests

On the attacker machine (e.g. Kali Linux), from `attack_tests/`:

```bash
chmod +x setup_kali.sh run_tests.sh
./setup_kali.sh                 # asks for the server IP and the HMAC secret
./run_tests.sh local step       # T1–T13, pauses before each test; saves results_local.txt
./run_tests.sh vpn <server-vpn-ip>
```

Audit-log tampering (on the server, after it has logged some readings):

```powershell
python tools/audit_tamper_test.py
```

---

## Security notes and limitations

- Readings travel over **HTTP without TLS**: they are authenticated, not encrypted.
- One shared HMAC key is compiled into the firmware; per-device keys, secure boot
  and flash encryption are future work.
- Rate limiting is per source IP; a distributed flood is not mitigated.
- The audit anchor is a local file; store it on a separate host or write-once
  storage to stop an attacker who can roll back both files.
- Anomalies used for training are synthetic; real sensor faults may differ.
- Never commit `.env`, `secrets.h` or any generated login files.

## Authors

Tarek Wael El Shabrawy, Youssef Assem Abdelfatah, and Dr. Ammar Ibrahim
(supervisor), Department of Computer Science, Arab Academy for Science,
Technology and Maritime Transport, Cairo, Egypt.
