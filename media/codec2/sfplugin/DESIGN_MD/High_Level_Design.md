# sfplugin High-Level Design Guide

## Purpose
The `sfplugin` directory (StageFright Plugin) bridges the gap between the public Android Media Framework (`MediaCodec`) and the modern Codec 2.0 Hardware Abstraction Layer (HAL). It translates high-level Android app requests into low-level, asynchronous hardware queue commands.

## 1. System Implementation, Architecture & Behavior

- Configurations: No specific configuration parameters are managed by this top-level design guide. Please refer to `CCodecConfig.md` for exhaustive parameter details.

## Architecture Big Picture
Below is the architectural stack. The goal of `sfplugin` is to completely encapsulate the complexities of Codec 2.0 (like asynchronous Work items, Block Pools, and C2 parameters) so that `MediaCodec` can operate using its standard, historically-compatible state machine.

### System & Interface Requirements
To successfully bridge the gap between `MediaCodec` and the Codec 2.0 HAL, the `sfplugin` system and its components must adhere to the following strict requirements:
*   **System Requirements:** The system must act as a fully asynchronous bridge. It is required to translate all standard Android framework media requests into C2 hardware commands without blocking the application's primary threads. It must also handle hardware failure states gracefully, translating them back to safe framework-level exceptions.
*   **Component Requirements:**
    *   `CCodec` is required to maintain the absolute state of the codec, intercepting out-of-order or invalid commands to protect the hardware.
    *   `CCodecBufferChannel` is required to manage the massive flow of video/audio data in real-time, enforcing memory limits (pipeline delays) so the hardware is not overwhelmed.
    *   `CCodecConfig` is required to translate hundreds of Android `MediaFormat` keys into strictly-typed `C2Param` structs for the hardware.
*   **Interface Requirements:** All exposed interfaces between the control plane (`CCodec`) and the data plane (`CCodecBufferChannel`) must be highly thread-safe. Callbacks coming from the HIDL/AIDL threads must be synchronized securely before modifying internal state.

```mermaid
graph TD
    App[Android App] --> MediaCodec[MediaCodec API]
    MediaCodec --> CCodec[CCodec (Control Plane)]
    CCodec --> CCodecConfig[CCodecConfig (Config Parser)]
    CCodec --> Channel[CCodecBufferChannel (Data Plane)]
    Channel --> Crypto[ICrypto / MediaDrm]
    Channel --> Tracker[PipelineWatcher / BuffersTracker]
    Channel --> HAL[Codec 2.0 HAL]

    subgraph sfplugin
    CCodec
    CCodecConfig
    Channel
    Tracker
    end
```

## System Timing and Threading Model
`sfplugin` operates in a highly asynchronous, multi-threaded environment to prevent blocking the application UI thread:
1.  **Application Thread**: The app calls `MediaCodec::queueInputBuffer`. This translates into a fast, non-blocking call into `CCodecBufferChannel` which immediately wraps the data into a `C2Work` item and queues it to the HAL.
2.  **sfplugin Internal Looper**: A dedicated `ALooper` thread handles state transition commands (`allocate`, `start`, `stop`). This prevents a slow hardware setup from freezing the data plane.
3.  **Hardware Callback Thread**: When the HAL finishes encoding/decoding, it fires an asynchronous callback. The `Codec2Client::Listener` receives this on an internal HIDL/AIDL thread and posts it to `CCodec::onWorkDone`.

## Core Component Data Flows

### The Configuration Flow (Setup)
1.  `MediaCodec` calls `configure` with an `AMessage` containing all format parameters (bitrate, dimensions, color profiles).
2.  `CCodec` routes this to `CCodecConfig`.
3.  `CCodecConfig` parses the hundreds of possible keys and translates them into explicitly-typed `C2Param` objects (e.g., `KEY_BIT_RATE` -> `C2_PARAMKEY_BITRATE`).
4.  These parameters are pushed to the hardware component to set up its internal engine.

### The Buffer Flow (Steady State)
1.  **Input:** Buffers are queued into `CCodecBufferChannel`. If the stream is encrypted, the channel invokes `ICrypto` to decrypt or prepare the buffer.
2.  **Tracking:** The `PipelineWatcher` registers the buffer timestamp and increments the in-flight count.
3.  **Hardware Execution:** The hardware consumes the buffer asynchronously.
4.  **Output:** The HAL signals completion. `CCodecBufferChannel` converts the output `C2Buffer` back into a framework `MediaCodecBuffer`.
5.  **Rendering:** If connected to a Surface, the channel queues the output buffer to the Android Window Manager (SurfaceFlinger) and records the latch/presentation time using `presentFence`.

## Guidelines for Safe Extension & Updates

### Extension & Modification
When modifying the `sfplugin` module, adhere to the following guidelines:
*   **Asynchronous Processing:** Any new feature bridging `MediaCodec` to Codec 2.0 must preserve the asynchronous nature of the data plane. Do not introduce blocking calls inside the callback thread or `CCodecBufferChannel` queue operations.
*   **Component Modularity:** Ensure that configuration parsing stays strictly inside `CCodecConfig` and data flow logic stays within `CCodecBufferChannel`. `CCodec` should purely act as the control state machine.

### Regression Prevention
To prevent regressions when extending `sfplugin`:
*   **Thread Safety Invariants:** The strict lock hierarchies between `QueueSync`, `mInput/mOutput` mutexes, and `PipelineWatcher` must not be bypassed. Doing so will introduce deadlocks or race conditions during HAL callbacks.
*   **Error Propagation:** Any new error states encountered from the Codec 2.0 HAL MUST be wrapped in the `tryAndReportOnError` or `toStatusT()` mechanisms to ensure they bubble up correctly to the Java framework as `CodecException`s rather than silently crashing the media server.

## Further Reading
For specific implementation details on how each of these components handles edge cases, memory pools, and state locking, refer to the individual component documents:
*   [CCodec Details](CCodec.md)
*   [CCodecBufferChannel Details](CCodecBufferChannel.md)
*   [CCodecConfig Details](CCodecConfig.md)
*   [Codec Nodes Details](CodecNodes.md)
