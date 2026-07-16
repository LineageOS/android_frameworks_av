# Android Codec2 & CCodec Telemetry and Debugging Manual

This guide serves as a practical, system-level manual for AOSP platform engineers, testing engineers, and partner SoC developers debugging media framework layers under `frameworks/av/media/codec2`.

---

## 1. CCodec Logcat Telemetry Reference

The Stagefright bridge implementation (`CCodec`, `CCodecBufferChannel`) communicates its internal state transitions, configurations, and frame paths to system logs using distinct log tags.

### Key Log Tags:
*   `CCodec`: Top-level component control commands, state shifts, surface bindings, and parameter adaptations.
*   `CCodecBufferChannel`: Heavy queueing pipelines, graphic memory allocation channels, block pool handoffs, and sync mechanisms.
*   `Codec2Client`: Binder IPC operations, driver service discovery, component allocation commands, and hardware state diagnostics.
*   `PipelineWatcher`: Operational latencies, thread load, processing delays, and queue scheduling blocks.

### Standard Telemetry Logs:

#### A. Component Instantiation & Discovery
When `MediaCodec` queries the system and initiates the Codec2 driver, you will observe standard initialization stages:
```text
I/Codec2Client: Available services: [default, software]
I/CCodec: __c2_generate_api_level_current: C2 API level: 120
D/CCodec: [c2.android.avc.decoder] Inside initiateAllocateComponent
D/Codec2Client: Creating component c2.android.avc.decoder from service default
I/CCodec: Created component [c2.android.avc.decoder]
```

#### B. Parameter Configuration & Format Adaptation
When custom configuration maps (`AMessage` blocks) are parsed and dynamic format variables are applied to standard `C2Param` fields:
```text
D/CCodecConfig: query failed for parameters: ... [C2_OMITTED]
D/CCodecConfig: c2 fields: ...
D/CCodec: [c2.android.avc.decoder] Inside initiateConfigureComponent
I/CCodecConfig: configure format: mime=video/avc, width=1920, height=1080, color-format=2130708361 ...
I/CCodecConfig: color aspects: range=2, primaries=1, transfer=3, matrix=1
```
> [!NOTE]
> Warnings like `query failed ... [C2_OMITTED]` are typical and indicate the vendor driver does not implement specific optional configuration blocks; CCodec falls back to standard default parameters.

#### C. Buffer & Surface binding
```text
D/CCodecBufferChannel: [c2.android.avc.decoder] setSurface: Surface generation 12023
D/CCodecBufferChannel: [c2.android.avc.decoder] Created GraphicBlockPool for surface; allocator = Gralloc
I/CCodecBufferChannel: [c2.android.avc.decoder] query output block pool: allocated pool ID = 12
```

---

## 2. Dynamic Format Trips & Resolution Changes

One of the most complex parts of high-definition video playback is adapting to dynamic stream properties (such as H.264/H.265 bitstream resolution shifts) on the fly without stopping the hardware decoder.

When a resolution shift is detected in the input bitstream, the driver triggers a **Trip State** back to CCodec:
```text
D/CCodec: [c2.android.avc.decoder] onWorkDone: resolution changed detected: 1920x1080 -> 1280x720
I/CCodec: [c2.android.avc.decoder] handling format change trip
D/CCodecBufferChannel: [c2.android.avc.decoder] stopUseOutputSurface: preparing dynamic surface transition
D/CCodec: [c2.android.avc.decoder] format changed: old=video/avc(1920x1080), new=video/avc(1280x720)
I/MediaCodec: [c2.android.avc.decoder] format changed event dispatched to client
```

---

## 3. Common Error Conditions & Troubleshooting

### A. Watchdogs & Stuck Components
To prevent the Android media framework from freezing indefinitely when a hardware/software driver hangs, CCodec registers a background watchdog handler thread:
*   If a state operation (e.g. `stop()`, `flush()`, or `release()`) blocks for more than **500ms**, the CCodec watchdog fires:
```text
W/CCodec: [c2.android.avc.decoder] initiateReleaseIfStuck: component has been stuck in state: Stopping for 550ms!
E/CCodecWatchdog: Component c2.android.avc.decoder is stuck! Dumping thread stacks...
E/CCodecWatchdog: --- STACK TRACE ---
... (Backtrace highlighting locks inside vendor HAL binder transacts) ...
I/CCodec: [c2.android.avc.decoder] Watchdog releasing component resources forcefully
```
> [!WARNING]
> If you observe `initiateReleaseIfStuck` stack traces in your log files, it indicates a multi-threading lockup or hardware stall within the vendor HAL layer; investigate the vendor driver's internal queue handlers.

### B. `C2_BAD_STATE` & Driver Crashes
If the C2 driver service process encounters a segmentation fault or hardware panic, the IPC Binder link is severed:
```text
E/IServiceManager: Service c2.android.avc.decoder died!
E/Codec2Client: Binder link to HAL service dead!
E/CCodecBufferChannel: [c2.android.avc.decoder] queueInputBuffer failed: C2_BAD_STATE (-PERM)
E/CCodec: [c2.android.avc.decoder] Component encountered fatal error: C2_CORRUPTED
I/MediaCodec: [c2.android.avc.decoder] dispatching error code: -1007 (ERROR_RESOURCE_DIED)
```

### C. `C2_NO_MEMORY` & Buffer Pool Exhaustion
When the system runs out of physical hardware memory (e.g., Gralloc pages or ION heaps) or the client application holds onto too many output frames without releasing them:
```text
E/Gralloc4: Allocator failed to allocate block of size 1920x1080: Out of Memory (OOM)
E/C2BlockPool: Failed to fetch graphic block from Gralloc pool: C2_NO_MEMORY (-ENOMEM)
W/CCodecBufferChannel: [c2.android.avc.decoder] queueInputBuffer: BlockPool is full; stalling feed pipeline
W/PipelineWatcher: Pipeline has been full for 120ms (smoothness score drop)
```
*   **Action Plan:** Filter logcat for `Gralloc` and check if there is a graphic memory leak, or check if the app client is stalling by keeping references to `MediaCodec::releaseOutputBuffer()` targets.

---

## 4. Color-Space & High Dynamic Range (HDR) Diagnostics

A common issue in platform video pipeline integrations is washed-out colors or improper saturation levels, especially on HDR10 / HDR10+ / Dolby Vision streams. This is usually caused by static/dynamic metadata descriptors getting dropped during translation:

### A. How to check Color Aspects & Dataspaces:
Filter logs for CCodec parameter definitions and check the specific color integer properties:
```text
I/CCodecConfig: color-transfer: 16 (Transfer function: SMPTE ST 2084 / PQ)
I/CCodecConfig: color-standard: 6 (Color standard: BT.2020)
I/CCodecConfig: color-range: 2 (Full Range)
D/CCodecBufferChannel: [c2.android.avc.decoder] Output surface dataspace changed to 0x10400000 (HAL_DATASPACE_BT2020_PQ)
```
*   **Diagnostic Tip:** If the output dataspace drops down to `0x0` (Default/sRGB) or `0x10010000` (BT.709/SDR) during playback of an HDR stream, the static PQ metadata was lost or the display surface has failed to negotiate BT.2020 capability parameters.

### B. Checking HDR Static Metadata Handoffs:
Verify that standard HDR10 parameter keys are present in dynamic configurations:
*   `hdr-static-info` parses the mastering display specifications (color coordinate primaries, white points, min/max luminance ranges).
```text
D/CCodecConfig: parsed HDR static info: Primaries: R[0.708, 0.292] G[0.170, 0.797] B[0.131, 0.046] White[0.3127, 0.3290], Luminance: Min 0.0001 Max 1000.0000
```
*   If the master luminance primary metrics are logged as standard zero variables, the HDR static descriptors were stripped during demuxing or failed to map to the `C2HdrStaticMetadataInfo` parameters.

---

## 5. Interactive Dumpsys & Command-Line Playbook

Platform engineers can query dynamic information from currently active media sessions directly using standard CLI tools:

### A. Query Active Media Codec Sessions via Dumpsys:
```bash
adb shell dumpsys media.codec
```
This command dumps:
*   All active codec classes, processes (`pids`), and resource ownership profiles.
*   Current state statistics (Configured/Running) and active frame formats.
*   Active memory metrics, registered BlockPool IDs, and hardware instance IDs.
*   The raw properties of input and output queues.

### B. Tracking Frame Latency Performance:
Using the parsed dumpsys charts, platform developers can inspect the active frame metrics:
```text
  MediaCodec: c2.android.avc.decoder (0xf4a28230)
    State: Running
    Client Process ID: 12053
    Queued Frames: 320, Rendered: 318, Dropped: 2
    Processing Latency (avg): 14.2ms
    Frame Render Tracker:
      Pending render count: 2
```

### C. Focused Logging:
To capture CCodec actions cleanly without logcat pollution, run:
```bash
adb shell setprop log.tag.CCodec DEBUG
adb shell setprop log.tag.CCodecBufferChannel DEBUG
adb shell setprop log.tag.Codec2Client DEBUG
adb logcat -s CCodec CCodecBufferChannel Codec2Client PipelineWatcher
```
