from common import (
    TRUSTED_SENSOR_ID,
    current_timestamp,
    generate_signature,
    new_nonce,
    post_json,
    show_response,
)


def run():
    timestamp = current_timestamp()
    nonce = new_nonce()
    signature = generate_signature(TRUSTED_SENSOR_ID, 5.4, 48.0, timestamp, nonce)
    payload = {
        "sensor_id": TRUSTED_SENSOR_ID,
        "temperature": 9.9,
        "humidity": 48.0,
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": signature,
    }
    return show_response(
        "TEST 05 - MESSAGE TAMPERING AFTER SIGNING",
        post_json(payload),
        expected_status=401,
        expected_fields={"attack_type": "Invalid HMAC Signature"},
    )


if __name__ == "__main__":
    run()
