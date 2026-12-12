import os
import subprocess
import sys
from pathlib import Path


def find_test_file(number):
    matches = sorted(Path(__file__).parent.glob(f"test_{number:02d}_*.py"))
    return matches[0] if matches else None


def main():
    passed_count = 0
    unexpected_count = 0

    print("MEDIGUARD AI SECURITY TEST SUITE")
    print("Running tests 01 through 10 sequentially.\n")

    step_mode = os.environ.get("MEDIGUARD_STEP") == "1"

    for number in range(1, 11):
        if step_mode:
            input(f"\n>>> Press Enter to run test {number:02d} (take your screenshot first if needed)...")
        test_file = find_test_file(number)
        if test_file is None:
            print(f"Test {number:02d}: UNEXPECTED RESULT (file missing)")
            unexpected_count += 1
            continue

        completed = subprocess.run(
            [sys.executable, str(test_file)],
            cwd=Path(__file__).parent,
            text=True,
            capture_output=True,
        )
        print(completed.stdout, end="")
        if completed.stderr:
            print(completed.stderr, end="", file=sys.stderr)

        passed = "RESULT: PASS" in completed.stdout
        if passed:
            passed_count += 1
        else:
            unexpected_count += 1
        print(f"Test {number:02d}: {'PASS' if passed else 'UNEXPECTED RESULT'}")

    print(f"\nPassed: {passed_count}/10")
    print(f"Unexpected: {unexpected_count}/10")
    return 0 if unexpected_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
