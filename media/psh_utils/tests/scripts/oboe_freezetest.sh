#!/bin/bash
#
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
#

# Runs OboeTester through various freeze checks
#
# The android device is a complicated ecosystem, so freezing a process may not be guaranteed.
#
# Prerequisite:
#   OboeTester app installed on the device (com.mobileer.oboetester)
#
# Usage:
#   $ ./oboe_freezetest.sh

set -euo pipefail

sample_rate=48000
frames=24000
package="com.mobileer.oboetester"
freeze_retries=3

# Check if OboeTester is installed.
if ! adb shell pm list packages | grep -q "$package"; then
  echo "Error: $package package not found. Please install OboeTester first."
  exit 1
fi

# (note that a duration of 1000000 is for practical purposes infinite.)
base_configuration=""
base_configuration+=" --ei duration 1000000"
base_configuration+=" --ez background true --ez foreground_service 1"
base_configuration+=" --ei sample_rate $sample_rate"

#input specific
base_configuration+=" --es in_channel_mask stereo --es in_format pcm_16_bit"

# output specific
base_configuration+=" --es out_channel_mask stereo --es out_format pcm_16_bit"

##############
# System Configuration
# Capture original screen timeout to restore later
original_timeout=$(adb shell settings get system screen_off_timeout)

function cleanup() {
  echo "Restoring system settings..."
  if [[ -n "${original_timeout}" ]]; then
    adb shell settings put system screen_off_timeout "$original_timeout"
  fi
  adb shell am force-stop "$package"
}
trap cleanup EXIT

# Configure 5 second screen timeout for the test.
adb shell settings put system screen_off_timeout 5000

# Define what modes we are testing.
mode_array=()
mode_array+=(in_fast in_mmap in_normal)
mode_array+=(out_deep out_fast out_mmap out_mmap_offload out_normal out_offload)

# Test loop:  iterate through each mode.
for mode in "${mode_array[@]}"; do
  configuration="$base_configuration"

  echo "================================================================"
  echo "TESTING MODE: $mode"
  echo "================================================================"

  if [[ "$mode" == "in_fast" ]]; then
    configuration+=" --es test input"
    configuration+=" --es in_perf lowlat"
    configuration+=" --ez in_use_mmap false"
    echo "(in fast):"

  elif [[ "$mode" == "in_mmap" ]]; then
    configuration+=" --es test input"
    configuration+=" --es in_perf lowlat"
    configuration+=" --ez in_use_mmap true"
    echo "(in mmap):"

  elif [[ "$mode" == "in_normal" ]]; then
    configuration+=" --es test input"
    configuration+=" --es in_perf none --ei buffer_capacity $frames"
    configuration+=" --ez in_use_mmap false"
    echo "(in normal):"

  elif [[ "$mode" == "out_deep" ]]; then
    configuration+=" --es test output"
    configuration+=" --es out_perf powersave --ei buffer_capacity $frames"
    configuration+=" --ez out_use_mmap false"
    echo "(out deep buffer):"

  elif [[ "$mode" == "out_fast" ]]; then
    configuration+=" --es test output"
    configuration+=" --es out_perf lowlat"
    configuration+=" --ez out_use_mmap false"
    echo "(out fast):"

  elif [[ "$mode" == "out_mmap" ]]; then
    configuration+=" --es test output"
    configuration+=" --es out_perf lowlat"
    configuration+=" --ez out_use_mmap true"
    echo "(out mmap):"

  elif [[ "$mode" == "out_mmap_offload" ]]; then
    configuration+=" --es test output"
    configuration+=" --es out_perf powersave_offload --ei buffer_frames $frames"
    configuration+=" --ez out_use_mmap true --es out_sharing exclusive"
    echo "(out mmap offload):"

  elif [[ "$mode" == "out_normal" ]]; then
    configuration+=" --es test output"
    configuration+=" --es out_perf none --ei buffer_capacity $frames"
    configuration+=" --ez out_use_mmap false"
    echo "(out normal):"

  elif [[ "$mode" == "out_offload" ]]; then
    configuration+=" --es test output"
    configuration+=" --es out_perf powersave_offload"
    configuration+=" --ez out_use_mmap false"
    echo "(out classic offload):"

  else
    echo "unknown mode $mode"
    exit 1
  fi

  # Launch and freeze oboetester.
  # Note: As binder activity may kill oboetester during freeze,
  # we retry $freeze_retries times.
  for ((retry=1; retry<=freeze_retries; retry++)); do
    echo "adb shell am start -n $package/.MainActivity $configuration"
    adb shell am start -n "$package/.MainActivity" $configuration

    # wait for oboetester to launch and stabilize
    sleep 5

    # check we are not in standby
    echo "Checking that audio is active (not in standby) before freeze..."
    if ! adb shell dumpsys media.audio_flinger | grep -q "^  Standby: no"; then
      echo "Error: AudioFlinger is in standby. OboeTester may have failed to start audio."
      exit 1
    fi

    # Now freeze.
    pid=$(adb shell pidof -s "$package")
    if [[ -n "$pid" ]]; then
      adb shell am freeze --sticky "$pid"
    else
      echo "Error: Could not find PID for $package"
      exit 1
    fi

    echo "After freeze"

    # Should wait at least 1 second to stabilize after freezing.
    sleep 1
    waited=1

    # validate we are frozen
    if adb shell am isfrozen "$pid" | grep -q "false"; then
      echo "unable to freeze, retry $retry"
      adb shell am force-stop "$package"
      if [[ $retry -eq $freeze_retries ]]; then
        echo "Failed to freeze after $freeze_retries attempts"
        exit 1
      fi
    else
      break
    fi
  done

  # Wait for audioflinger to go into standby.
  while [[ $waited -lt 100 ]] \
      && adb shell dumpsys media.audio_flinger | grep -q "^  Standby: no"; do
    sleep 1
    ((waited++))
  done

  # Are we really in standby?
  # Note: OffloadThreads may not be in Standby but still do not take any wakelocks.
  if adb shell dumpsys media.audio_flinger | grep -q "^  Standby: no"; then
    echo "Wait unsuccessful for AudioFlinger standby." \
         " May be acceptable only for direct/offload but we count as failure." \
         " Checking outstanding Wakelocks."
    adb shell dumpsys power | grep "Wake Locks" -A 8
    exit 1
  else
    echo "Waited $waited seconds for AudioFlinger standby."
    adb shell dumpsys power | grep "Wake Locks" -A 3
  fi

  # Stop oboetester.
  adb shell am force-stop "$package"

done

echo "All tests passed successfully!"
