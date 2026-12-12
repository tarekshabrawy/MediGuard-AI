import os
from pathlib import Path


def _load_dotenv_file():
    """Read KEY=VALUE lines from a .env file next to this script (no extra package needed)."""
    env_path = Path(__file__).with_name(".env")
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv_file()

# Target API: local test -> http://<SERVER-LAN-IP>:5000/api/sensor_reading
#             VPN test   -> http://<SERVER-VPN-IP>:5000/api/sensor_reading
API_URL = os.environ.get(
    "MEDIGUARD_API_URL",
    "http://127.0.0.1:5000/api/sensor_reading",
)

TRUSTED_SENSOR_ID = "ESP32_ROOM_1"

# Must be the same value as MEDIGUARD_HMAC_SECRET in the backend's .env.
# Put it in a .env file next to this script, or set it as an environment variable.
_secret = os.environ.get("MEDIGUARD_HMAC_SECRET") or os.environ.get("MEDIGUARD_SENSOR_SECRET")
if not _secret:
    raise SystemExit(
        "MEDIGUARD_HMAC_SECRET is not set. Create a .env file next to the test scripts "
        "with MEDIGUARD_HMAC_SECRET=<same value as the backend .env>."
    )
SECRET_KEY = _secret.encode("utf-8")
