#!/bin/bash

ITERATIONS=50
CRASH_DETECTED=0

for i in $(seq 1 $ITERATIONS); do
    echo "Iteration $i..."
    adb logcat -c
    # Run test and capture stderr/stdout
    output=$(adb shell LD_LIBRARY_PATH=/data/local/tmp/my_test /data/local/tmp/my_test/mediametrics_exit_test 2>&1)
    exit_code=$?

    # Check for RefBase fatal error in output
    if echo "$output" | grep -q -E "incStrong|FORTIFY|destroyed mutex"; then
        echo "Crash detected in output!"
        echo "$output"
        CRASH_DETECTED=1
        break
    fi

    # Check logcat for crash
    logcat_output=$(adb logcat -d | grep -E "Fatal|tombstone|FORTIFY|destroyed mutex")
    if [ ! -z "$logcat_output" ]; then
        echo "Crash detected in logcat!"
        echo "$logcat_output"
        CRASH_DETECTED=1
        break
    fi

    if [ $exit_code -ne 0 ]; then
        echo "Non-zero exit code: $exit_code"
        echo "$output"
        CRASH_DETECTED=1
        break
    fi

    # Small sleep to let device settle
    sleep 0.1
done

if [ $CRASH_DETECTED -eq 1 ]; then
    echo "Verification FAILED: Crash reproduced."
    exit 1
else
    echo "Verification PASSED: No crashes detected."
    exit 0
fi
