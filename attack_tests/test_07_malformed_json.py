from common import post_raw_json, show_response


MALFORMED_JSON = '{"sensor_id":"ESP32_ROOM_1","temperature":5.4,"humidity":48.0'


def run():
    return show_response(
        "TEST 07 - MALFORMED JSON",
        post_raw_json(MALFORMED_JSON),
        expected_status=400,
        expected_fields={
            "success": False,
            "message": "Invalid JSON payload",
            "attack_detected": True,
        },
    )


if __name__ == "__main__":
    run()
