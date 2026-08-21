# Android Audio Monitor (`audio_monitor.py`) Design & Architecture Specification

## 1. Executive Summary & Goals

`audio_monitor.py` is a real-time, multi-threaded audio subsystem observability tool for Android
devices connected via ADB. It inspects all layers of the Android audio stack—from high-level Java
`AudioService` and `MediaMetrics` down to native `AudioFlinger`, `AAudio` / `MMAP`, and Bluetooth
audio HAL / sink latency controllers.

### Key Goals & Constraints
- **Poll Cycle & Streaming**: Configurable 1-second default background poll intervals synchronized
  with continuous streaming logcat (with a configurable timestamp-based lookback, default 2.0s, to
  guarantee zero event loss across restarts).
- **Comprehensive Subsystem Coverage**:
  1. Streaming Logcat (`AudioTrack`, `AudioRecord`, `AudioFlinger`, `AAudio`, `Oboe`,
     `bt_btif_av`, `bt_audio_hal`, `DeviceHalAidl`, `Spatializer`).
  2. `dumpsys media.metrics` (`audio.track.<N>`, `audio.record.<N>`, `audio.thread.<N>`,
     `audio.stream.<N>`, `audio.mmap.<N>`).
  3. `dumpsys media.audio_flinger` (Mixer, Direct, Record, MMAP, and Spatializer threads; Active
     Track & Record tables; Decimal Server Framecounts; Patches; Bluetooth latency modes).
  4. `dumpsys audio` (`PlaybackActivityMonitor`, muting sources, `piid` to `portId` mapping,
     `MediaFocusControl`, volume changes, device connections).
  5. `dumpsys media.aaudio` / `aaudioservice` (Low-latency MMAP streams, endpoints, XRuns, automatic
     service discovery).
  6. `dumpsys bluetooth_manager` (A2DP service status, codec offload, AVRCP playback events).
- **Object Correlation & Port ID Unification**: Unifies objects across `media.metrics` keys
  (`audio.track.78`), `AudioFlinger` track IDs (`audio.track.1`), `AudioService` players (`piid`),
  and native `AudioPort` IDs (`port_75`), eliminating duplicate UI rows.
- **Strict Liveness Reconciliation with Grace Periods**: Inactive/historical metrics are
  automatically cross-verified against ground-truth native tables (`AudioFlinger` and `AAudio`)
  with a 2-second grace period for newly created objects to prevent startup race conditions.
- **Curses 3-Panel Interface**: Top Left (Active Audio Objects), Top Right (AudioFlinger Threads &
  BT Latency), Bottom (Chronological Event Log).
- **Graceful Session Reporting**: Intercepts `SIGINT` (Ctrl-C) and generates an aggregated summary
  report per unique client `<PID, UID>`, object timelines, and thread statistics.

---

## 2. Multi-Threaded Architecture Overview

```
                          ┌────────────────────────┐
                          │    Target Device       │
                          │   (ADB Connection)     │
                          └───────────┬────────────┘
                                      │
       ┌──────────────────────────────┼──────────────────────────────┐
       │                              │                              │
┌──────▼───────┐              ┌───────▼────────┐             ┌───────▼────────┐
│ LogcatWorker │              │MediaMetricsWkr │             │AudioFlingerWkr │
│ (Stream -T 1)│              │(dumpsys metrics│             │(dumpsys flinger│
└──────┬───────┘              └───────┬────────┘             └───────┬────────┘
       │                              │                              │
       │       ┌──────────────────────┼──────────────────────┐       │
       │       │                      │                      │       │
┌──────▼───────▼┐              ┌──────▼────────┐      ┌──────▼───────▼┐
│AudioServiceWkr│              │AAudioServicWkr│      │ BluetoothMgrWkr│
│(dumpsys audio)│              │(dumpsys aaudio│      │(dumpsys bt_mgr)│
└──────┬────────┘              └───────┬───────┘      └───────┬────────┘
       │                               │                      │
       └───────────────────────┬───────┴──────────────────────┘
                               │ Thread-Safe Ingestion
                               ▼
               ┌───────────────────────────────┐
               │      AudioMonitorState        │
               │  - objects: Dict[key, Obj]    │
               │  - port_to_key: Dict[int, str]│
               │  - threads: Dict[id, Thread]  │
               │  - clients: Dict[key, Client] │
               │  - event_log: Deque[EventItem]│
               │  - Monotonic seq_id Counter   │
               │  - Lock (threading.Lock)      │
               └───────────────┬───────────────┘
                               │
               ┌───────────────┴───────────────┐
               ▼                               ▼
       ┌───────────────┐               ┌───────────────┐
       │ CursesDisplay │               │ConsoleDisplay │
       │ (Interactive) │               │ (--no-curses) │
       │ Resize-Safe   │               │ Monotonic Seq │
       └───────────────┘               └───────────────┘
```

---

## 3. Data Sources & Worker Thread Specifications

### Worker 1: `LogcatWorker` (Streaming Logcat)
- **Startup Catch-Up**: Uses timestamp-based lookback calculated from device time:
  `adb logcat -d -T "MM-DD HH:MM:SS.000" -v threadtime` (derived from `--lookback <seconds>`,
  default 2.0s).
- **Continuous Live Streaming**: Launches `adb logcat -T 1 -v threadtime` to immediately stream
  newly generated lines without re-dumping historical buffers.
- **Clean Subprocess Termination**: Exposes a `stop()` method that explicitly calls
  `proc.terminate()` and joins the reader thread, unblocking Python standard I/O pipes on exit.
- **Filtered Tags**:
  - `AudioTrack`, `AudioRecord`, `AudioFlinger`, `AudioPolicy`, `AudioService`
  - `AAudio`, `Oboe`, `bt_btif_av`, `bt_audio_hal`, `DeviceHalAidl`, `Spatializer`
- **Event Classification**:
  - `SUCCESS`: Start, ctor, create, connect events.
  - `WARN`: Stop, pause, disconnect, underrun, xrun, timeout events.
  - `ERROR`: Crash, fatal, failure, error lines.
  - `HIGHLIGHT`: Bluetooth latency mode transitions, spatializer state changes.

---

### Worker 2: `MediaMetricsWorker` (`dumpsys media.metrics`)
- **Source**: `adb shell dumpsys media.metrics`
- **Line Regex**: `^\s*(\d+):\s*\{([^,]+),\s*\(([^)]*)\),\s*\(([^)]*)\),\s*\((.*)\)\}`
- **Parsed Prefixes**:
  - `audio.track.<N>`
  - `audio.record.<N>`
  - `audio.thread.<N>`
  - `audio.stream.<N>`
  - `audio.mmap.<N>`
- **Extracted Properties**:
  - `usage`: Integer / string mapped via `USAGE_MAP` (e.g. `0x1` -> `MEDIA`,
    `0xD` -> `ASSISTANCE_SONIFICATION`).
  - `contentType`: Mapped via `CONTENT_TYPE_MAP` (`SONIFICATION`, `MUSIC`, `SPEECH`, `MOVIE`).
  - `flags`: Formatted from hexadecimal / mask (`FLAG_DEEP_BUFFER`, `FLAG_FAST`,
    `FLAG_MUTE_HAPTIC` for output; `FAST`, `HW_HOTWORD`, `RAW` for input).
  - `sampleRate`, `channelCount`, `encoding` (`PCM_16_BIT`, `PCM_FLOAT`, etc.).
  - `playerIId`: Mapped to Java `AudioPlaybackConfiguration` `piid`.
  - `portId`: Mapped to native AudioPort ID and registered in `state.port_to_key`.
  - `underrun`: Tracks buffer underrun / XRun occurrences.
  - `event#`: Lifecycle transitions (`server.ctor`, `open`, `create`, `start`, `stop`, `pause`,
    `close`, `dtor`, `release`, `endAAudioStream`).
- **Memory Bounding**: Tracks seen transaction slots via a bounded `deque(maxlen=10000)` to
  eliminate memory leaks during extended monitoring runs.
- **Object History Accumulation**: Appends every metric event with timestamp and key-value
  properties to the object timeline for post-session reporting.

---

### Worker 3: `AudioFlingerWorker` (`dumpsys media.audio_flinger`)
- **Source**: `adb shell dumpsys media.audio_flinger`
- **Master Controls**: Parses `Master volume` and `Master mute`.
- **Audio Patches**: Correlates HAL threads to device patch IDs and sink types (`Patch <N>`).
- **Thread Blocks**:
  - Splits output by `Output thread`, `Input thread`, `MMAP Playback thread`,
    `MMAP Record thread`, and `Spatializer thread`.
  - Extracts I/O Handle, Thread Name (`AudioOut_D`, `AudioOut_15`), Thread TID, Category
    (`MIXER`, `RECORD`, `MMAP_PLAYBACK`, `SPATIALIZER`).
  - Extracts `Standby` (`yes`/`no`), `Sample rate`, `HAL format`, `Channel count`, `Devices`
    (output and bitmasked input devices), `AudioStreamOut flags` / `AudioStreamIn flags`.
  - Extracts `Frames written` / `Frames read` and computes per-second written frame rate.
- **Bluetooth Sink Latency Mode Tracking**:
  - Inspects `Bluetooth latency modes are enabled`.
  - Extracts `Supported latency modes` (`FREE`, `LOW`, `DYNAMIC_SPATIAL_AUDIO_SOFTWARE`,
    `DYNAMIC_SPATIAL_AUDIO_HARDWARE`).
  - Extracts `Current latency modes` / `Latency mode` / `Set latency mode`.
  - Emits real-time `HIGHLIGHT` event on mode transitions (e.g. `FREE -> LOW`).
- **Dual Track Table Parser (Playback vs. Record)**:
  - **Playback Track Table (`MixerThread`, `DirectOutputThread`, `SpatializerThread`)**:
    - Uses positional anchors `Active` (`yes`/`no`) and `PortMuted` (`false`/`true`).
    - Fallback regex parsing for legacy Android versions lacking the `PortMuted` column.
    - Converts hexadecimal `Server FrmCnt` (e.g. `00013DF4`, `064D7BB8`) to decimal integers
      (`81,396`, `105,741,240`).
    - Extracts `Gain dB` (`G db`), `Port Volume dB` (`PortVol dB`), `Usage`, `Content Type`,
      `Sample Rate`, `PID/UID`, `Session ID`, `Port ID`, and State (`A` = Active,
      `S` = Standby/Idle, `P` = Paused).
  - **Record Track Table (`RecordThread`)**:
    - Parses record table columns: `Active`, `Id`, `Client`, `Session`, `Port Id`,
      `S`, `Flags`, `Format`, `Chn mask`, `SRate`, `Source`, `Server FrmCnt`,
      `FrmRdy`, `Sil`, `Latency`.
    - Correctly extracts audio `Source` (`DEFAULT`, `MIC`, `CAMCORDER`, `VOICE_RECOGNITION`,
      `VOICE_COMMUNICATION`, etc.).
- **Authoritative Liveness Reconciliation with Grace Period**:
  - Accumulates `seen_tracks` during each parse cycle.
  - Cross-correlates objects via `find_object(key, port_id)`.
  - Any `AudioTrack` or `AudioRecord` in memory not present in `seen_tracks` is marked
    `is_alive = False`, `state = "CLOSED"` and pruned, **unless** it was created within the last
    2.0 seconds (grace period to allow MediaMetrics to complete initialization before
    AudioFlinger dump registration).

---

### Worker 4: `AudioServiceWorker` (`dumpsys audio`)
- **Source**: `adb shell dumpsys audio`
- **PlaybackActivityMonitor Integration**:
  - Parses `players:` list (`AudioPlaybackConfiguration` lines) with `piid`, `u/pid`, `state`,
    `usage`, `content`, `flags`, `sessionId`.
  - Parses `current piid to portId map:` to bind Java player instances to native AudioFlinger
    track ports via `find_object()`.
- **Muting State & Sources**:
  - Parses `### Playback activity` log for `event:muted updated source:<source>`.
  - Identifies muting sources: `opControlAudio` (AppOps / mic/cam/audio control),
    `streamVolume`, `masterMute`, `unmutePlayer`.
  - Maps mute status directly into `gain_mute` column in UI.
- **Focus & Device Connections**:
  - Parses `focus commands as seen by MediaFocusControl` (`requestAudioFocus`,
    `abandonAudioFocus`) and tracks `callingPack`.
  - Parses `### Device connections` and `### Volume changes`.
  - Uses bounded `deque(maxlen=2000)` collections for all parsed history blocks to prevent
    memory expansion.

---

### Worker 5: `AAudioServiceWorker` (`dumpsys media.aaudio` / `aaudioservice`)
- **Dynamic Service Discovery**: Probes `dumpsys media.aaudio` on startup; if unreachable or
  empty, falls back to `dumpsys aaudioservice` and caches the working command.
- **Stream Table Extraction**:
  - Matches active streams: `Handle`, `UID`, `Port`, `Run` (`yes`/`no`), `State`
    (`AAUDIO_STREAM_STATE_*`), `Format`, `Burst`, `Channels`, `Rate`.
- **MMAP Endpoints & XRuns**:
  - Tracks `Exclusive MMAP Endpoints` and `Shared Endpoints`.
- **Authoritative Liveness Reconciliation**:
  - Cross-verifies `AudioStream` and `AudioMmap` objects against `seen_ports`.
  - Historical streams from `media.metrics` absent in the AAudio dump are marked `is_alive = False`,
    `state = "CLOSED"` and pruned immediately (subject to the 2.0s creation grace period).

---

### Worker 6: `BluetoothManagerWorker` (`dumpsys bluetooth_manager`)
- **Source**: `adb shell dumpsys bluetooth_manager`
- **A2DP Service & Codec Offload**:
  - Tracks A2DP connection state and hardware offload status (`A2DP offload: true/false`).
- **AVRCP Playback Events**:
  - Parses `BTAudio Audio Playback State Events` (`Non-active -> Active`,
    `state=PLAYING` / `state=STOPPED`).
  - Employs bounded `deque(maxlen=2000)` to track processed event lines.

---

## 4. UI Design Rules & Panel Layout

The Curses interface splits the terminal window into 3 dedicated sections:

```
┌───────────────────────────────────────────────┬───────────────────────────────────────────────┐
│ ── ACTIVE AUDIO OBJECTS [N] ──────────────────│ ── AUDIOFLINGER THREADS & BT LATENCY [N] ─────│
│ CLASS  ID/PORT   PID/UID     USAGE/ATTR  GAIN │ Th#13 [MIXER] AudioOut_D (TID:1671) - ACTIVE  │
│ Track  #56/P:35  1824/1000   ASSIST     -24dB │   Dev: SPEAKER | PCM_FLOAT 48000Hz 2ch        │
│ Track  #78/P:75  8112/10357  MEDIA|0xA0 -infdB│   Written: 15,297,600 | BT Latency:FREE       │
│ Record #12/P:42  2105/10120  MIC|RAW      0dB │ Th#18 [SPATIALIZER] AudioOut_15 - ACTIVE      │
└───────────────────────────────────────────────┴───────────────────────────────────────────────┘
│ ── ROLLING EVENT LOG (Logcat, MediaMetrics, AudioFlinger, AudioService, AAudio, BT) ──────────│
│ [03:45:58.120] [METRICS ] audio.track.78 | Event: start | Client: com.miHoYo (8112/10357)     │
│ [03:45:59.040] [AUDIO_SVC] Playback      | player piid:207 event:muted updated source:opCtrl  │
└───────────────────────────────────────────────────────────────────────────────────────────────┘
```

### Panel 1: Top Left - Active Audio Objects
- **Height**: 52% of terminal height (minimum 8 rows).
- **Width**: Left 50% of terminal width.
- **Sorting**: Priority order by Class (`AudioTrack` -> `AudioRecord` -> `AudioStream` ->
  `AudioMmap`), then by ID ascending.
- **Columns**:
  1. `CLASS`: `Track`, `Record`, `Stream`, `Mmap` (Width: 6).
  2. `ID/PORT`: `#{ID}/P:{PortId}` (Width: 9).
  3. `PID/UID`: `{PID}/{UID}` (Width: 11).
  4. `USAGE/ATTR`: Subsystem Usage or Recording Source + Flags (e.g. `MEDIA|0xA0`, `MIC|RAW`)
     (Width: 11).
  5. `GAIN/MUTE`: Gain dB and Muting source (Width: 18):
     - Unmuted: `-24dB [UNMUTE]` or `0dB [UNMUTE]`.
     - Muted: `-infdB [MUTED:opCo]` or `-24dB [MUTED:stre]`.
     - Negative Infinity: Formatted as `-infdB` when `gain_db <= -90` or `math.isinf()`.
  6. `SERVER FRMS`: Decimal server framecount with real-time rate (Width: 18):
     - Format: `105,741,240 (+48,000/s)`.
  7. `STATE`: `ACTIVE`, `PAUSED`, `IDLE`, `STARTED` (Width: 8).
- **Color Coding**:
  - `Active` (Playing/Streaming): **Green** (`curses.COLOR_GREEN`).
  - `Muted` or `Paused`: **Yellow** (`curses.COLOR_YELLOW`).
  - `Idle` / `Stopped`: **White/Dim Gray** (`curses.COLOR_WHITE`).
  - `Dead` / `Closed`: Immediately pruned; never rendered.

---

### Panel 2: Top Right - AudioFlinger Threads & BT Latency
- **Height**: 52% of terminal height.
- **Width**: Right 50% of terminal width.
- **Sorting**: Ordered by I/O handle ascending.
- **Active Threads (`ACTIVE` / Standby == False)**:
  - **Header**: **Bold Green** (`Th#<ID> [<TYPE>] <Name> (TID:<TID>) - ACTIVE`).
  - **Properties Line**: **Bright Green**
    (`Dev: <Device> (<Patch>) | <Format> <Rate>Hz <Ch>ch | <Flags>`).
    - Input devices properly parsed via `AUDIO_DEVICE_BIT_IN` (0x80000000) mask.
  - **Written & Latency Line**: **Bright Green / Bold Cyan**:
    - Frames written: `Written: <Count> (+<Rate>/s)`.
    - BT Latency: `BT Latency: [<CurrentMode>] (Allowed: <Modes>)`.
    - If `CurrentMode == "LOW"`: Highlighted in **Bold Cyan**.
- **Standby Threads (`STANDBY` / Standby == True)**:
  - Rendered in **Subdued White/Dim Gray** so active processing threads stand out immediately.
- **Historical Pruning Rule**: Threads inactive for > 60 seconds are pruned from the active panel.

---

### Panel 3: Bottom - Rolling Event Log
- **Height**: Remaining 48% of terminal height.
- **Width**: 100% of terminal width.
- **Buffer**: Ring buffer holding up to 2,000 events.
- **Format**: `[{HH:MM:SS.mmm}] [{TAG:<9}] {KEY:<18} | {MESSAGE}`
- **Color Schemes**:
  - `SUCCESS` (Starts, creations, connects): **Green**.
  - `HIGHLIGHT` (BT latency transitions, focus acquisitions): **Cyan Bold**.
  - `WARN` (Stops, releases, underruns, pauses): **Yellow**.
  - `MUTED` (Muting state applied): **Yellow / Magenta**.
  - `ERROR` (Dumpsys failures, crashes): **Red**.
  - `INFO` (Parameter updates, configs): **White/Dim**.

---

### Display Resiliency & Console Mode
- **Terminal Resize & Width Safety**:
  - All row rendering functions clamp string lengths with `[:width - 1]` to prevent
    `curses.error: addwstr() returned ERR` when writing to the bottom-right coordinate.
  - Draw loops are enclosed in `try...except curses.error: pass` to handle asynchronous terminal
    resize transitions seamlessly.
  - Guarded against terminals without color support using `curses.has_colors()`.
- **Console Mode (`ConsoleDisplay`)**:
  - Implements monotonic sequence tracking (`seq_id`) for event streaming to ensure zero missed
    lines and prevent stream freezing once `deque` capacity is reached.
  - Provides non-blocking interactive exit via background `stdin_listener`.

---

## 5. Exit Summary Report Specification

When the user terminates the monitor (Ctrl-C or `q` key), `print_session_summary()` executes and
prints (or saves to `-o <file>`):

```
================================================================================
                 AUDIO MONITOR SESSION SUMMARY REPORT
================================================================================
Timestamp:       2026-08-21 14:30:00
Target Device:   localhost:38219
Total Duration:  0:01:45 (105.0s)
Total Events:    482
--------------------------------------------------------------------------------

────────────────────────────────────────────────────────────────────────────────
1. CLIENT AUDIO ACTIVITY SUMMARY (<PID, UID>)
────────────────────────────────────────────────────────────────────────────────
CLIENT (PID/UID)   PACKAGE / APP NAME         TRACKS/STREAMS   USAGES RECORDED
--------------------------------------------------------------------------------
1824/1000          android.uid.system         Trk:1 Rec:0 Strm:0 ASSISTANCE_SONIFICATION
2263/10265         android.uid.systemui       Trk:1 Rec:0 Strm:0 ASSISTANCE_SONIFICATION
8112/10357         com.miHoYo.GenshinImpact   Trk:1 Rec:0 Strm:0 MEDIA
  └─ Flags: FLAG_DEEP_BUFFER, FLAG_MUTE_HAPTIC
2105/10120         com.google.android.googlequicksearchbox Trk:0 Rec:1 Strm:0 MIC
  └─ Flags: FAST, RAW

────────────────────────────────────────────────────────────────────────────────
2. AUDIO OBJECT LIFECYCLE HISTORY [N OBJECTS]
────────────────────────────────────────────────────────────────────────────────
• [AudioTrack] audio.track.78 (Port:75, Session:433, Client:8112/10357 com.miHoYo.GenshinImpact)
   Attributes: Usage=MEDIA, CT=UNKNOWN, Flags=0xA00, Format=PCM_16_BIT 44100Hz 2ch
   Final State: STARTED | FrameCount: 105,741,240 (Hex: 0x064D7BB8) | Gain: -infdB
   Muted: True (opControlAudio)
   Event Timeline:
     └─ [02:34:59.114] server.ctor    _allowUid=10357, event#=server.ctor, internalTrackId=75
     └─ [02:34:59.120] create         channelMask=3, contentType=UNKNOWN, flags=0xA00
     └─ [02:34:59.125] start          event#=start, state=STATE_ACTIVE
     └─ [02:35:00.317] muted          source=opControlAudio

• [AudioRecord] audio.record.12 (Port:42, Client:2105/10120 com.google.android.googlequicksearchbox)
   Attributes: Source=MIC, Flags=0x1, Format=PCM_16_BIT 16000Hz 1ch
   Final State: STARTED | FrameCount: 320,000 | Latency: 20ms
   Event Timeline:
     └─ [02:35:02.100] create         channelMask=16, flags=0x1, sampleRate=16000
     └─ [02:35:02.150] start          event#=start, state=STATE_ACTIVE

────────────────────────────────────────────────────────────────────────────────
3. AUDIOFLINGER THREADS & BLUETOOTH SINK LATENCY [N THREADS]
────────────────────────────────────────────────────────────────────────────────
• Thread #13 [MIXER] AudioOut_D (TID: 1671) | Final Written Frames: 15,297,600
   Device/Sink: 0x2 (AUDIO_DEVICE_OUT_SPEAKER) (No Patch) | Flags: 0x6 (PRIMARY|FAST)
   Bluetooth Latency: Mode=FREE | Supported Sink Modes=[FREE] | Latency Enabled=True

• Thread #18 [SPATIALIZER] AudioOut_15 (TID: 1890) | Final Written Frames: 8,420,100
   Device/Sink: 0x8 (AUDIO_DEVICE_OUT_BLUETOOTH_A2DP) (Patch 3) | Flags: 0x8 (SPATIALIZER)
   Bluetooth Latency: Mode=LOW | Supported Sink Modes=[FREE, LOW] | Latency Enabled=True

================================================================================
End of Audio Monitor Session Report.
================================================================================
```

---

## 6. Command-Line Reference

```bash
# Standard interactive curses interface on default connected ADB device
./audio_monitor.py

# Target a specific device serial
./audio_monitor.py -s localhost:38219

# Adjust poll interval (e.g. 0.5s for fast-reacting debugging)
./audio_monitor.py -s localhost:38219 -i 0.5

# Configure initial logcat lookback duration (default: 2.0s)
./audio_monitor.py -s localhost:38219 -l 5.0

# Run in headless CI / streaming console mode (no curses)
./audio_monitor.py -s localhost:38219 --no-curses

# Save exit report to file
./audio_monitor.py -s localhost:38219 -o /tmp/audio_report.txt

# Display CLI help and interpretation guide
./audio_monitor.py --help
```

---

## 7. Developer & Maintenance Extension Guide

### Key Architectural Guidelines
1. **Object Correlation & Unification**: Always correlate audio objects using
   `state.find_object(key=..., port_id=..., piid=...)` and maintain `state.port_to_key`. Native
   tracks, MediaMetrics entries, and Java player representations must map to the same conceptual
   `AudioObjectItem`.
2. **Dual AudioFlinger Table Formats**:
   - Playback tables (`MixerThread`, `DirectOutputThread`, `SpatializerThread`) contain
     `PortMuted`, `PortVol dB`, and `G db`.
   - Record tables (`RecordThread`) omit muting columns and contain audio `Source` and `Silence`
     counters.
   - Always parse playback and record track lines with format-specific parsing routines.
3. **Liveness Validation & Grace Periods**:
   - Cross-verify active objects against ground-truth native tables (`AudioFlinger` and `AAudio`).
   - Grant a 2-second grace period (`time.time() - obj.created_time < 2.0`) to avoid race
     conditions with MediaMetrics.
4. **Input Audio Device & Bitmask Handling**:
   - Always check for `AUDIO_DEVICE_BIT_IN = 0x80000000` when parsing device masks to avoid
     mistaking input devices for large positive or negative signed numbers.
5. **Memory Safety with Bounded Collections**:
   - Always wrap event caches, line histories, and transaction caches in bounded deques
     (`deque(maxlen=2000)` or `10000`) to prevent unbounded memory growth in long-running daemon
     sessions.
6. **Subprocess Termination**:
   - Long-running streaming processes (such as `adb logcat`) must be terminated explicitly with
     `proc.terminate()` inside worker `stop()` methods to break out of blocking Python I/O reads.
7. **Monotonic Event Sequencing**:
   - Console and log streamers must use monotonic `seq_id` tracking rather than direct deque
     indexing or slicing.
