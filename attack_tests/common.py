import hashlib
import hmac
import json
import time
import uuid

import requests

from mediguard_config import (
    API_URL,
    SECRET_KEY,
    TRUSTED_SENSOR_ID
)


# ============================================================
# MEDIGUARD AI - SHARED CYBERSECURITY TEST FUNCTIONS
# ============================================================


# ============================================================
# TIMESTAMP
# ============================================================

def current_timestamp():
    """
    Return the current Unix timestamp.
    """
    return int(time.time())


# ============================================================
# NONCE
# ============================================================

def new_nonce():
    """
    Generate a unique nonce for each request.
    """
    return str(uuid.uuid4())


# ============================================================
# HMAC SIGNATURE
# ============================================================

def generate_signature(
    sensor_id,
    temperature,
    humidity,
    timestamp,
    nonce
):
    """
    Generate MediGuard HMAC-SHA-256 signature.

    Message format:

    sensor_id|temperature|humidity|timestamp|nonce

    Example:

    ESP32_ROOM_1|5.40|48.00|timestamp|nonce
    """

    message = (
        f"{sensor_id}|"
        f"{float(temperature):.2f}|"
        f"{float(humidity):.2f}|"
        f"{timestamp}|"
        f"{nonce}"
    )

    key = SECRET_KEY

    # Support either:
    # SECRET_KEY = b"secret"
    # or:
    # SECRET_KEY = "secret"

    if isinstance(key, str):
        key = key.encode("utf-8")

    signature = hmac.new(
        key,
        message.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()

    return signature


# ============================================================
# CREATE AUTHENTICATED PAYLOAD
# ============================================================

def make_authenticated_payload(
    sensor_id=TRUSTED_SENSOR_ID,
    temperature=5.4,
    humidity=48.0,
    timestamp=None,
    nonce=None
):
    """
    Automatically create a correctly authenticated
    MediGuard sensor request.

    Timestamp and nonce are generated automatically unless
    explicitly supplied by a test.
    """

    if timestamp is None:
        timestamp = current_timestamp()

    if nonce is None:
        nonce = new_nonce()

    signature = generate_signature(
        sensor_id,
        temperature,
        humidity,
        timestamp,
        nonce
    )

    return {
        "sensor_id": sensor_id,
        "temperature": temperature,
        "humidity": humidity,
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": signature
    }


# ============================================================
# NORMAL JSON REQUEST
# ============================================================

def post_json(payload):
    """
    Send a normal JSON request to the MediGuard Flask API.
    """

    try:

        response = requests.post(
            API_URL,
            json=payload,
            timeout=10
        )

        return response

    except requests.RequestException:

        return None


# ============================================================
# RAW JSON REQUEST
# Used by TEST 07 - MALFORMED JSON
# ============================================================

def post_raw_json(raw_payload):
    """
    Send raw JSON text exactly as provided.

    This is required for malformed JSON testing because using
    requests.post(..., json=payload) would automatically produce
    valid JSON.
    """

    try:

        response = requests.post(
            API_URL,
            data=raw_payload,
            headers={
                "Content-Type": "application/json"
            },
            timeout=10
        )

        return response

    except requests.RequestException:

        return None


# ============================================================
# READ JSON RESPONSE
# ============================================================

def response_data(response):
    """
    Safely return the JSON response as a Python dictionary.
    """

    if response is None:
        return {}

    try:
        return response.json()

    except ValueError:
        return {}


# ============================================================
# DISPLAY + VALIDATE TEST RESULT
# ============================================================

def show_response(
    title,
    response,
    expected_status=None,
    expected_fields=None,
    **kwargs
):
    """
    Display the response and automatically determine whether
    the observed result matches the expected test behavior.

    Returns:
        True  -> PASS
        False -> UNEXPECTED RESULT
    """

    print()
    print("=" * 60)
    print("MEDIGUARD AI SECURITY TEST")
    print(title)
    print("=" * 60)

    print()
    print("Target:")
    print(API_URL)


    # ========================================================
    # API CONNECTION FAILURE
    # ========================================================

    if response is None:

        print()
        print("ERROR:")
        print("MediGuard Flask API is not reachable.")

        print()
        print("Expected:")
        print(API_URL)

        print()
        print("Start the MediGuard backend and try again.")

        print()
        print("RESULT: UNEXPECTED RESULT")

        return False


    # ========================================================
    # HTTP STATUS
    # ========================================================

    print()
    print("HTTP Status:", response.status_code)


    # ========================================================
    # RESPONSE BODY
    # ========================================================

    try:

        data = response.json()

        print()
        print("Response:")

        print(
            json.dumps(
                data,
                indent=4
            )
        )

    except ValueError:

        data = {}

        print()
        print("Response:")
        print(response.text)


    # ========================================================
    # START RESULT VALIDATION
    # ========================================================

    passed = True


    # ========================================================
    # EXPECTED HTTP STATUS
    # ========================================================

    if expected_status is not None:

        if isinstance(
            expected_status,
            (list, tuple, set)
        ):

            if response.status_code not in expected_status:
                passed = False

        else:

            if response.status_code != expected_status:
                passed = False


    # ========================================================
    # EXPECTED JSON VALUES
    # ========================================================

    if expected_fields:

        for field, expected_value in expected_fields.items():

            actual_value = data.get(field)

            if actual_value != expected_value:

                passed = False


    # ========================================================
    # FINAL RESULT
    # ========================================================

    print()

    if passed:

        print("RESULT: PASS")

    else:

        print("RESULT: UNEXPECTED RESULT")


    return passed