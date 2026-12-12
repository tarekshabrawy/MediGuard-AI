from common import (
    current_timestamp,
    generate_signature,
    new_nonce,
    post_json,
    show_response,
)


def run():
    sensor_id = "ESP32_UNKNOWN_TEST"
    timestamp = current_timestamp()
    nonce = new_nonce()
    payload = {
        "sensor_id": sensor_id,
        "temperature": 5.4,
        "humidity": 48.0,
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": generate_signature(sensor_id, 5.4, 48.0, timestamp, nonce),
    }
    return show_response(
        "TEST 06 - UNKNOWN SENSOR ID",
        post_json(payload),
        expected_status=401,
        expected_fields={"attack_type": "Unknown Sensor ID"},
    )


if __name__ == "__main__":
    run()
