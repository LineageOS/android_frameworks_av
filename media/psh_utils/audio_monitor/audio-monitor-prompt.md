# Android Audio Monitor (`audio_monitor.py`) Requirements

## Overview

Build a Python script that monitors audio activity through ADB: `audio_monitor.py`.

The script evaluates Android device audio changes on a poll cycle of once per second, while
streaming buffers continuously accumulate data in the background.

---

## Key Requirements

1. **Logcat Streaming Worker**
   - Reads `logcat` in a streaming fashion, evaluating the latest log entries per poll.
   - Looks back with `adb logcat` for the prior 2 seconds to ensure zero gaps on 1-second polls.
   - Filters and displays logs with tags starting with `"AudioTrack"`, `"AudioRecord"`, or
     `"AudioFlinger"`.

2. **MediaMetrics Worker (`dumpsys media.metrics`)**
   - Polls `adb shell dumpsys media.metrics`.
   - For all audio objects, displays entries of the forms:
     - `audio.track.<N>`
     - `audio.record.<N>`
     - `audio.thread.<N>`
     - `audio.stream.<N>`
   - Assembles lifecycle history for each audio object for printing on closure.
   - Caches `AudioAttributes` for each audio object for display.

3. **AudioFlinger Worker (`dumpsys media.audio_flinger`)**
   - Polls `adb shell dumpsys media.audio_flinger`.
   - Displays activity on a per-thread basis.
   - Displays thread flags and output device patches.
   - When connected to Bluetooth, displays the `LOW_LATENCY` mode—both the currently selected mode
     and the set of supported sink modes.

4. **AudioService Worker (`dumpsys audio`)**
   - Polls `adb shell dumpsys audio` (the Java audio service).
   - Displays activity from the Playback activity log, and correlates with `media.metrics` and
     `audio_flinger`.
   - Notifies of muting states (AppOps, client stream volume, master mute, etc.).
   - Displays changes in Device Connections (Bluetooth, wired, speaker).
   - Displays audio focus commands and package requests.
   - Displays stream volume changes.

5. **AAudio Service Worker (`dumpsys media.aaudio`)**
   - Polls `adb shell dumpsys media.aaudio` / `dumpsys aaudioservice`.
   - Displays changes when new AAudio MMAP / legacy streams are created.

6. **Bluetooth Manager Worker (`dumpsys bluetooth_manager`)**
   - Polls `adb shell dumpsys bluetooth_manager`.
   - Displays relevant A2DP state changes and codec offload status.

7. **Graceful Session Reporting**
   - Intercepts `Ctrl-C` (`SIGINT`) and `q` hotkeys.
   - Prints a comprehensive status summary for each unique audio client `<PID, UID>` covering
     activity, usages recorded, object timelines, and thread statistics.

8. **Curses 3-Panel Display Mode**
   - Using the `curses` library, divides the display window into three dedicated panels:
     - **Top Left Panel (Active Audio Objects)**: Shows current active `AudioTrack`, `AudioRecord`,
       `AudioStream`, and `AudioMmap` objects ordered by class and port ID / index `<N>`, with
       `AudioAttributes` displayed. As objects are closed or released by destructors, verifies
       against `audio_flinger` and `aaudio` dumpsys and removes dead objects from the panel.
       Displays decimal server frame counts (converted from hex) with real-time rate
       (+/- frames/sec), overall volume gain, and muting state.
     - **Top Right Panel (AudioFlinger Threads & BT Latency)**: Shows current active `AudioFlinger`
       threads ordered by port ID / index `<N>`. Inactive/historical threads are pruned after 60
       seconds. Updates written frames, frame rates, and Bluetooth latency modes (current +
       supported sink modes) dynamically with each poll cycle.
     - **Bottom Panel (Rolling Event Log)**: Shows a chronological rolling log of all detected
       subsystem events as they occur. New events appear at the bottom and older events scroll off
       the top.

9. **CLI Usability & Permissions**
   - Provides a comprehensive `--help` flag with usage instructions and interpreting guidelines.
   - Ensures the script is directly executable (`chmod +x audio_monitor.py`).

---

## Sources for Research

### 1. Buganizer
- Search for bugs containing for example `"LOW_LATENCY and USAGE_GAME"`
- Hotlists: (Add hotlists here)

### 2. Google Drive / Technical Documentation
- For example Bluetooth Technical Guide

### 3. Code Search Paths
- `frameworks/base/services/core/java/com/android/server/audio/`
- `frameworks/av/services/mediametrics/`
- `frameworks/av/media/libaaudio/`
- `frameworks/av/media/libaudioclient/`
- `frameworks/av/services/audiopolicy/`
- `frameworks/av/services/audioflinger/`
- `frameworks/av/services/oboeservice/`
- `packages/modules/Bluetooth/`
