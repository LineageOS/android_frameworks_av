#!/bin/bash

# Restarts audioserver with debug malloc backtracing.
#
# Usage:
#
# ./memoryleak.sh
# ( do some audio )
# adb shell dumpsys media.audio_flinger --memory

adb root
adb shell setprop libc.debug.malloc.program audioserver
adb shell setprop libc.debug.malloc.options backtrace=8
adb shell setenforce 0
adb shell pkill audioserver
