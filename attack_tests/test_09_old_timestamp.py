import time

from common import TRUSTED_SENSOR_ID, make_authenticated_payload, post_json, show_response


def run():
    payload = make_authenticated_payload(
        TRUSTED_SENSOR_ID, 5.4, 48.0, timestamp=int(time.time()) - 120
    )
    return show_response(
        "TEST 09 - OLD TIMESTAMP",
        post_json(payload),
        expected_status=401,
        expected_fields={"attack_type": "Old Timestamp"},
    )


if __name__ == "__main__":
    run()
