# Android Audio Monitor (`audio_monitor.py`)

A real-time, multi-threaded audio subsystem observability and diagnostics tool for Android devices
connected via ADB.

`audio_monitor.py` inspects every layer of the Android audio stack—from high-level Java
`AudioService` and `MediaMetrics` down to native `AudioFlinger`, `AAudio` / `MMAP`, and Bluetooth
audio HAL / sink latency controllers.

---

## Key Features

- **Multi-Threaded Real-Time Ingestion**: Runs 6 concurrent background workers polling dumpsys
  subsystems while continuously streaming logcat events with zero gap loss.
- **Audio Object Correlation & Port Unification**: Correlates MediaMetrics items (`audio.track.78`),
  AudioFlinger tracks, Java player instances (`piid`), and native `AudioPort` IDs (`port_75`),
  unifying them into coherent lifecycle objects without duplicate UI entries.
- **Playback & Record Track Table Parsing**: Dedicated parsers for both playback tracks (with Gain,
  Port Volume dB, and Muting state) and record tracks (with Audio Source, silence counters, and
  input flags).
- **Bluetooth Sink Latency Tracking**: Tracks active Bluetooth latency modes (`FREE`, `LOW`,
  `DYNAMIC_SPATIAL_AUDIO_*`) and supported sink modes in real-time.
- **Spatializer Thread & Bitmasked Devices**: Supports Spatializer playback threads and accurately
  parses input audio device bitmasks (`AUDIO_DEVICE_BIT_IN = 0x80000000`).
- **3-Panel Interactive Curses UI**: Responsive terminal interface with auto-resizing safety and
  instant hotkey response.
- **Streaming Console Mode**: `--no-curses` mode with monotonic sequence tracking for CI/CD and
  headless automation environments.
- **Session Summary & Report Export**: Automatically aggregates activity per unique client
  `<PID, UID>` upon exit (`Ctrl-C` or `q`), detailing usages, flags, thread frames, and complete
  object timelines. Can also export the report directly to a file (`-o`).

---

## Prerequisites

- **Python**: Python 3.8+ (uses standard library modules: `curses`, `subprocess`, `threading`,
  `argparse`, `re`, `datetime`, `unittest`).
- **ADB**: `adb` must be available in your `PATH`.
- **Target Device**: Android device connected via USB or TCP/IP (`adb devices`) with ADB debugging
  enabled.

---

## Quick Start & Usage

```bash
# Make the script executable
chmod +x audio_monitor.py

# Launch interactive Curses UI on the default connected device
./audio_monitor.py

# Target a specific device serial
./audio_monitor.py -s localhost:38219

# Adjust poll interval (e.g. 0.5s for rapid debugging)
./audio_monitor.py -i 0.5

# Configure logcat lookback window (default: 2.0s)
./audio_monitor.py -l 5.0

# Run in streaming console mode (suitable for logs and CI)
./audio_monitor.py --no-curses

# Save the exit summary report to a file
./audio_monitor.py -o /tmp/audio_summary.txt

# Show command-line help and usage options
./audio_monitor.py --help
```

---

## Command-Line Options Reference

| Flag | Long Option | Default | Description |
| :--- | :--- | :--- | :--- |
| `-s` | `--serial` | `None` (default ADB device) | Target ADB device serial number |
| `-i` | `--interval` | `1.0` | Background polling interval in seconds |
| `-l` | `--lookback` | `2.0` | Initial logcat lookback window in seconds |
| | `--no-curses` | `False` | Run in streaming console mode without Curses UI |
| `-o` | `--output` | `None` | Save the exit session summary report to a file |
| `-h` | `--help` | | Show help message, architecture overview, and exit |

---

## Architecture & Subsystem Coverage

| Worker Thread | Source | Monitored Data Points |
| :--- | :--- | :--- |
| `LogcatWorker` | `adb logcat` | Tags: `AudioTrack`, `AudioRecord`, `AudioFlinger`, `AAudio` |
| `MediaMetricsWkr` | `media.metrics` | `audio.track.*`, `audio.record.*`, `audio.stream.*` |
| `AudioFlingerWkr` | `audio_flinger` | Mixer, Record, Spatializer threads; tracks; BT latency |
| `AudioServiceWkr` | `dumpsys audio` | `PlaybackActivityMonitor`, mute sources, focus, volume |
| `AAudioServiceWkr` | `media.aaudio` | MMAP streams, endpoints, sample rates, XRuns |
| `BluetoothMgrWkr` | `bluetooth_mgr` | A2DP state, codec hardware offload, AVRCP events |

---

## Interactive Interface & Controls

### 3-Panel Layout
- **Top-Left (Active Audio Objects)**: Shows currently active `AudioTrack`, `AudioRecord`,
  `AudioStream`, and `AudioMmap` objects with Port IDs, PID/UID, package names, Usage/Flags,
  Gain dB, Muting source, and real-time Server Frame Rate (`+frames/s`).
- **Top-Right (AudioFlinger Threads & BT Latency)**: Displays thread handles, thread types (Mixer,
  Record, Spatializer, MMAP), HAL device patches, format/rate, cumulative frames written, and active
  Bluetooth latency modes.
- **Bottom (Rolling Event Log)**: Color-coded chronological stream of subsystem events across all
  layers.

### Hotkeys & Exit
- **Interactive Exit**: Press `q`, `Q`, `ESC`, `Ctrl-C`, or `Ctrl-D` to stop monitoring and view the
  aggregated session summary report.
- **Console Mode Exit**: Press `q` followed by `Enter` or send `SIGINT` (`Ctrl-C`).

---

## Automated Test Suite (`test_audio_monitor.py`)

A comprehensive standalone test suite with 23 unit and integration test cases is included to
validate parsers, formatting utilities, state unification, and report generation without requiring a
live device.

### Running Tests

```bash
# Run all unit tests with verbose output
python3 -m unittest -v test_audio_monitor.py

# Run directly via Python
python3 test_audio_monitor.py
```

### Test Coverage Areas

1. **Formatting & Bitmask Helpers (`TestFormattingHelpers`)**:
   - Audio usages, content types, input/output flags, input device bitmasks (`0x80000000`),
     sample formats, and audio sources.
2. **Data Models & Client Aggregation (`TestDataModels`)**:
   - Object lifecycle states, frame delta calculations, thread frame tracking, and unique client
     count tracking (`set` structures).
3. **State Container & Port Unification (`TestAudioMonitorState`)**:
   - Multi-key object lookup, port ID correlation across MediaMetrics and AudioFlinger, dead object
     pruning, and monotonic event sequencing.
4. **Subsystem Dumpsys & Logcat Parsers (`TestSubsystemParsers`)**:
   - `MediaMetricsWorker` (`dumpsys media.metrics --all`).
   - `AudioFlingerWorker` (Mixer, Record, and Spatializer threads; playback and record track
     tables).
   - `AudioServiceWorker` (`dumpsys audio` players, `piid` to `portId` map, focus commands).
   - `AAudioServiceWorker` (`dumpsys media.aaudio` streams, hex/decimal channel masks).
   - `BluetoothManagerWorker` (`dumpsys bluetooth_manager` A2DP states).
   - `LogcatWorker` (AudioFlinger underruns, AudioTrack constructor logs).
5. **Session Reporting & Summary Export (`TestSessionSummaryReporting`)**:
   - Client activity aggregation, object lifecycle history, thread stats, and export to disk (`-o`).

---

## Static Verification & Lint

```bash
# 1. Verify Python 3 syntax compilation
python3 -m py_compile audio_monitor.py test_audio_monitor.py

# 2. Test CLI options and help output
./audio_monitor.py --help
./audio_monitor.py -h

# 3. Test headless streaming console mode
./audio_monitor.py --no-curses -i 1.0 -l 2.0

# 4. Verify line lengths (<= 100 chars) and clean whitespace
python3 -c "
for fname in ['audio_monitor.py', 'test_audio_monitor.py', 'README.md']:
    with open(fname) as f:
        for i, l in enumerate(f, 1):
            assert len(l.rstrip('\r\n')) <= 100, f'{fname}:{i} exceeds 100 chars'
print('All files pass line length checks.')
"
```

---

## Documentation & References

- [Architecture & Design Doc](audio-monitor-design-doc.md): Detailed architectural specification,
  liveness reconciliation model, regex rules, and data structures.
- [Requirements Prompt](audio-monitor-prompt.md): Original functional requirements and research
  sources.
