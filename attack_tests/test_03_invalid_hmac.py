from common import (
    TRUSTED_SENSOR_ID,
    current_timestamp,
    new_nonce,
    post_json,
    show_response,
)


def run():
    payload = {
        "sensor_id": TRUSTED_SENSOR_ID,
        "temperature": 5.4,
        "humidity": 48.0,
        "timestamp": current_timestamp(),
        "nonce": new_nonce(),
        "signature": "0" * 64,
    }
    return show_response(
        "TEST 03 - INVALID HMAC SIGNATURE",
        post_json(payload),
        expected_status=401,
        expected_fields={
            "attack_detected": True,
            "attack_type": "Invalid HMAC Signature",
        },
    )


if __name__ == "__main__":
    run()
