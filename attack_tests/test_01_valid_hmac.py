from common import TRUSTED_SENSOR_ID, make_authenticated_payload, post_json, show_response


def run():
    payload = make_authenticated_payload(TRUSTED_SENSOR_ID, 5.4, 48.0)
    return show_response(
        "TEST 01 - VALID HMAC AUTHENTICATION",
        post_json(payload),
        expected_status=200,
        expected_fields={"success": True},
    )


if __name__ == "__main__":
    run()
