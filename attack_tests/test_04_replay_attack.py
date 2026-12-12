from common import TRUSTED_SENSOR_ID, make_authenticated_payload, post_json, show_response


def run():
    payload = make_authenticated_payload(TRUSTED_SENSOR_ID, 5.4, 48.0)
    first_passed = show_response(
        "TEST 04A - ORIGINAL AUTHENTICATED REQUEST",
        post_json(payload),
        expected_status=200,
        expected_fields={"success": True},
    )
    second_passed = show_response(
        "TEST 04B - REPLAY ATTEMPT",
        post_json(payload),
        expected_status=401,
        expected_fields={"attack_type": "Replay Nonce"},
    )
    return first_passed and second_passed


if __name__ == "__main__":
    run()
