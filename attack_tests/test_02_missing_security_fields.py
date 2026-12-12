from common import TRUSTED_SENSOR_ID, post_json, show_response


def run():
    payload = {
        "sensor_id": TRUSTED_SENSOR_ID,
        "temperature": 5.4,
        "humidity": 48.0,
    }
    return show_response(
        "TEST 02 - MISSING SECURITY FIELDS",
        post_json(payload),
        expected_status=400,
        expected_fields={
            "success": False,
            "attack_detected": True,
            "message": "Missing fields: timestamp, nonce, signature",
        },
    )


if __name__ == "__main__":
    run()
