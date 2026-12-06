# CCodec Helper Classes Implementation Details

## Overview
The `sfplugin` directory relies on several robust helper classes to parse configurations, manage buffer format mappings, build metadata, and monitor pipeline health. These classes support the main `CCodec` and `CCodecBufferChannel` logic.

---
## 1. System Implementation, Architecture & Behavior

### Configurations
These helper classes do not directly expose configuration parameters. Instead, they act upon the configurations translated by `CCodecConfig` and state changes managed by `CCodec`.
- `Codec2InfoBuilder` translates HAL-reported configuration limits into `MediaCodecInfo`.
- `PipelineWatcher` limits in-flight buffers based on `C2ActualPipelineDelayTuning`.

---

### `CCodecBuffers`
**Implementation Overview**: Defines the abstract and concrete implementations for input and output buffer tracking (e.g., `LinearInputBuffers`, `GraphicOutputBuffers`).
**System Interaction**: Interacts directly with `MediaCodecBuffer` to wrap raw `C2Block` allocations.
**State Management**: Maintains an array/vector of active buffers (`mBuffers`). It tracks which slots are owned by the client (framework) and which are owned by the codec.
**Life Cycle**: Initialized during `CCodecBufferChannel::start`. Buffers are acquired, filled, and returned throughout the active pipeline lifecycle until `flush` or `stop` clears the lists.

---

### `CCodecResources`
**Implementation Overview**: Tracks global resource usage across all `CCodec` instances in the system to prevent exhausting hardware limits (like concurrent video decoder instances).
**State Management**: Typically static or globally synchronized states that tally active codecs.

---

### `Codec2Buffer` & `Codec2InfoBuilder`
**Implementation Overview**: `Codec2Buffer` provides wrappers representing standard byte/graphic buffers. `Codec2InfoBuilder` constructs the `MediaCodecInfo` capabilities (e.g., supported profiles, levels, framerates, color formats) by querying the C2 HAL components directly.
**System Interaction**: Used heavily during `MediaCodecList` initialization to publish device capabilities to the framework layer.

---

### `PipelineWatcher`
**Implementation Overview**: Monitors the number of in-flight `C2Work` items.
**State Management**: Tracks `std::map<uint64_t, Clock::time_point>` representing work indices pushed to the HAL.
**Life Cycle**: Started when the codec runs. Used to calculate processing latency and block enqueue operations if the pipeline depth exceeds the allowed maximum.

---

### `FrameReassembler`
**Implementation Overview**: Used for specific audio codecs that output fragments or require fixed-size inputs. It buffers incoming bytes and reassembles them into correctly-sized frames before feeding them to the Codec 2.0 component.
**State Management**: Maintains an internal byte buffer array or circular buffer.
