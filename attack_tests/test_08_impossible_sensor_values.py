from common import TRUSTED_SENSOR_ID, make_authenticated_payload, post_json, show_response


def run():
    payload = make_authenticated_payload(TRUSTED_SENSOR_ID, 999, -20)
    return show_response(
        "TEST 08 - IMPOSSIBLE SENSOR VALUES",
        post_json(payload),
        expected_status=400,
        expected_fields={
            "attack_type": "Impossible Sensor Values",
            "message": "Impossible sensor values detected",
        },
    )


if __name__ == "__main__":
    run()
