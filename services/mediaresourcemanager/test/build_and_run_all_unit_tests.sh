#!/bin/bash
#
# Helper script to manage building, deploying, and running ResourceManager unit tests.
#

# List of test binaries to manage
TEST_BINARIES=(
    "ResourceManagerService_test"
    "ResourceObserverService_test"
    "ServiceLog_test"
    "UidObserver_test"
    "ResourceManagerMetrics_test"
)

# Helper to ensure we have root permissions and device is ready
ensure_adb_root() {
    echo "Ensuring adb root..."
    adb root
    adb wait-for-device
}

# Initialize variables to track which actions to perform
DO_UPDATE=false
DO_BUILD=false
DO_PUSH=false
DO_RUN=false

# Function to display usage
usage() {
    echo "Usage: $0 [-u] [-b] [-p] [-r] [specific_test_name]"
    echo "  -u    Update device state (disable-verity, reboot, remount)"
    echo "  -b    Build test binaries"
    echo "  -p    Push test binaries to device"
    echo "  -r    Run the tests on device"
    echo ""
    echo "Optional: Specify a single test binary name after flags (e.g. ResourceManagerMetrics_test)"
    exit 1
}

# Parse command line arguments
while getopts "ubpr" opt; do
    case ${opt} in
        u ) DO_UPDATE=true ;;
        b ) DO_BUILD=true ;;
        p ) DO_PUSH=true ;;
        r ) DO_RUN=true ;;
        * ) usage ;;
    esac
done

# If no arguments were provided, show usage
if [ $OPTIND -eq 1 ]; then usage; fi

# 1. Update logic (run once after fresh flash)
if [ "$DO_UPDATE" = true ]; then
    echo "Updating device state (rebooting to remount with write access)..."
    adb wait-for-device; adb root; adb disable-verity; adb reboot;
    sleep 5;
    adb wait-for-device; adb root; adb remount;
fi

# 2. Build logic
if [ "$DO_BUILD" = true ]; then
    # Check if the environment is set up (root path defined)
    if [ -z "$ANDROID_BUILD_TOP" ]; then
        echo "Error: ANDROID_BUILD_TOP not set. Please source build/envsetup.sh first."
        exit 1
    fi

    # Source envsetup to define the 'm' function inside our subshell
    echo "Sourcing AOSP build environment setup..."
    . "$ANDROID_BUILD_TOP/build/envsetup.sh"

    # Check if the environment is lunch-configured
    if [ -z "$TARGET_PRODUCT" ]; then
        echo "Error: AOSP target product not set. Please run 'lunch' first."
        exit 1
    fi

    echo "Building test targets: ${TEST_BINARIES[*]}..."
    m "${TEST_BINARIES[@]}"
fi

# 3. Push logic
if [ "$DO_PUSH" = true ]; then
    ensure_adb_root
    echo "Pushing test binaries to device directory..."
    for bin in "${TEST_BINARIES[@]}"; do
        target_dir="/data/nativetest64/$bin/"
        adb shell mkdir -p "$target_dir"
        adb push "$OUT$target_dir$bin" "$target_dir"
    done
    sleep 2;
fi

# 4. Run logic
if [ "$DO_RUN" = true ]; then
    ensure_adb_root

    # Shift past parsed options to check for specific test positional arg
    shift $((OPTIND - 1))
    SPECIFIC_TEST=$1

    if [ -n "$SPECIFIC_TEST" ]; then
        echo "--- Executing Specific Test: $SPECIFIC_TEST ---"
        # Validate that the test exists in our target list
        if [[ " ${TEST_BINARIES[*]} " =~ " ${SPECIFIC_TEST} " ]]; then
            adb shell "logcat -c; /data/nativetest64/$SPECIFIC_TEST/$SPECIFIC_TEST"
        else
            echo "Error: $SPECIFIC_TEST is not a valid resource manager test."
            echo "Valid tests: ${TEST_BINARIES[*]}"
            exit 1
        fi
    else
        echo "Running all tests..."
        adb shell "logcat -c"
        for bin in "${TEST_BINARIES[@]}"; do
            echo "----------------------------------------"
            echo "Executing $bin..."
            echo "----------------------------------------"
            adb shell "/data/nativetest64/$bin/$bin"
        done
    fi
fi
