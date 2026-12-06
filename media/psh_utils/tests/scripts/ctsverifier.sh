#!/bin/bash
# Copyright (C) 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Prepares the device to run CtsVerifier
# https://source.android.com/docs/compatibility/cts/verifier#setup

if ! adb get-state 1>/dev/null 2>&1; then
    echo "Error: No device connected or adb not responding."
    exit 1
fi

# requires root
adb root || exit 1

# https://source.android.com/docs/core/connect/device-identifiers
adb shell appops set com.android.cts.verifier android:read_device_identifiers allow

# https://developer.android.com/guide/app-compatibility/restrictions-non-sdk-interfaces
adb shell settings put global hidden_api_policy 1

# allow reports to be saved under the device's external top-level directory.
adb shell appops set com.android.cts.verifier MANAGE_EXTERNAL_STORAGE allow

adb shell am compat enable ALLOW_TEST_API_ACCESS com.android.cts.verifier

# For Android 14 and higher, grant permission to turn on the screen
adb shell appops set com.android.cts.verifier TURN_SCREEN_ON allow
