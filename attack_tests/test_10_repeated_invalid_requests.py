from common import TRUSTED_SENSOR_ID, current_timestamp, new_nonce, post_json, response_data, show_response


def run():
    print("\n" + "=" * 60)
    print("MEDIGUARD AI SECURITY TEST")
    print("TEST 10 - CONTROLLED REPEATED INVALID REQUESTS")
    print("=" * 60)
    print("\nExactly 10 controlled invalid authentication requests will be sent.")

    passed = True
    for request_number in range(1, 11):
        payload = {
            "sensor_id": TRUSTED_SENSOR_ID,
            "temperature": 5.4,
            "humidity": 48.0,
            "timestamp": current_timestamp(),
            "nonce": new_nonce(),
            "signature": "invalid-controlled-test-signature",
        }
        response = post_json(payload)
        data = response_data(response)
        request_passed = (
            response is not None
            and response.status_code == 401
            and data is not None
            and data.get("attack_type") == "Invalid HMAC Signature"
        )
        passed = passed and request_passed
        if response is None:
            print(f"\nRequest {request_number}: API unreachable")
        else:
            print(f"\nRequest {request_number}: HTTP {response.status_code}")
            print(data if data is not None else response.text)

    print("\nRESULT: " + ("PASS" if passed else "UNEXPECTED RESULT"))
    return passed


if __name__ == "__main__":
    run()
