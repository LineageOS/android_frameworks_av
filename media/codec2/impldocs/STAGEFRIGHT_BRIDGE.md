# The Stagefright Bridge (`CCodec`)

`CCodec` (located in `frameworks/av/media/codec2/sfplugin/CCodec.cpp`) is the translation layer inside `libstagefright` that bridges legacy, message-oriented Java `MediaCodec` framework APIs with the modern, functional, transaction-oriented Codec2 framework.

---

## 1. Architectural Translation Layer

`MediaCodec` expects a state-oriented, push-pull architecture where it explicitly requests input and output buffers. Codec2, however, expects a functional, transactional pipeline (`C2Work`).

`CCodec` resolves this mismatch using two primary classes:
*   **`CCodec`**: Handles top-level API translations, lifecycle states, format mapping, and thread management.
*   **`CCodecBufferChannel`**: Manages actual payload queues, graphic surface synchronization, memory block allocations, and pipeline throttling.

---

## 2. Configuration Mapping & Format Dictionary Translators

Android applications configure codecs using `MediaFormat`, which is a string-based dictionary (e.g. `KEY_WIDTH`, `KEY_BIT_RATE`, `KEY_COLOR_TRANSFER`).

<pre class="mermaid">
graph LR
    App[MediaFormat Dictionary] -->|String Key Query| Config[CCodecConfig]
    Config -->|Call Mapper Functions| Mapper[Codec2Mapper]
    Mapper -->|Convert Enum / Bitmask| Param[C2Param Struct]
    Param -->|config_cs| Comp[C2ComponentInterface]
</pre>

### A. Format Conversion via `CCodecConfig`:
1.  **Translation Phase**: `CCodecConfig` intercepts `MediaFormat` keys and translates them into strongly-typed Codec2 parameters (`C2Param`).
2.  **Reflection**: It relies heavily on `C2ParamReflector` to match string keys to standard `C2Config` indices.
3.  **Application**: It packages these parameters and pushes them down to the `C2ComponentInterface` via `config()`.

### B. Standard Format Mapping via `Codec2Mapper`:
`Codec2Mapper` (`frameworks/av/media/codec2/sfplugin/Codec2Mapper.cpp`) handles explicit type conversion for complex enumerated types:
*   **Profile / Level Conversions**: Translates SDK profiles (e.g. `AVCProfileHigh`, `HEVCProfileMain10`) to `C2Config::profile_t` enum values.
*   **Color Aspects**: Maps `MediaFormat` keys (`COLOR_STANDARD_BT709`, `COLOR_TRANSFER_HLG`) to `C2ColorAspectsStruct`.
*   **Audio Packaging & DRC**: Maps AAC packaging types (`AACPackagingADTS` vs `AACPackagingRAW`) and DRC compression curves.

---

## 3. Message Dispatch & Threading

`CCodec` uses the Android `ALooper` and `AHandler` system to prevent binder transactions from freezing the application UI.

<pre class="mermaid">
graph TD
    App[App Thread: MediaCodec.queueInputBuffer] -->|Binder Call| CCodec[CCodec]
    CCodec -->|Post Message| Looper[CCodec Background ALooper Thread]
    Looper -->|Process Message| Channel[CCodecBufferChannel]
    Channel -->|Create C2Work| C2Queue[C2Component::queue_nb]
</pre>

*   **Asynchronous Isolation**: When the app calls a method (like `start()` or `flush()`), `CCodec` does not execute it directly. It posts a message to its internal background looper.
*   **Pipeline Watcher**: To prevent the background looper from flooding the HAL driver with too many frames, `PipelineWatcher` monitors the number of works currently inside the driver. If the driver is saturated, `CCodec` applies backpressure, pausing the queue feed.

---

## 4. Graphic Buffer Node Translation Adapters (`C2NodeImpl`, `C2OMXNode`, `C2AidlNode`)

When recording video or encoding camera streams, graphics buffers are pushed into an input surface. `CCodec` uses node adapters (`frameworks/av/media/codec2/sfplugin/C2NodeImpl.cpp`) to handle buffer transfer notifications between `GraphicBufferSource` and Codec2 components:

*   **`C2NodeImpl` / `C2OMXNode`**: Legacy HIDL node adapter that receives graphic buffer empty/fill calls from `GraphicBufferSource` over legacy IOMX interfaces and translates them into `C2Work` submissions.
*   **`C2AidlNode`**: Modern AIDL node adapter interfacing with `AidlGraphicBufferSource`. It handles native buffer ownership handshakes directly over stable NDK binder interfaces.

---

## 5. Native Codec2 InputSurface

In legacy designs, `CCodec` relied on `C2OMXNode` wrappers and `IGraphicBufferSource` interfaces which introduced unwanted IPC latency. The modern framework eliminates this by utilizing direct HAL interfaces (supported only on **C2AIDL**):
*   **`IInputSurface`** & **`IInputSurfaceConnection`**
*   **`IInputSink`**

This allows the Camera Server or other producers to queue input frames directly into the codec process, supporting both persistent and non-persistent surfaces securely without middleman overhead.

---

## 6. Buffer Lifecycle in MediaCodec

To support the transition from the legacy `MediaCodecBuffer` to the modern `Codec2Buffer` hierarchy, `CCodec` manages the following lifecycle structures internally:
*   **Buffer Handlers**: Input buffers are categorized into subclasses like `SlotInputBuffers`, `LinearInputBuffers`, and `GraphicInputBuffers` based on payload.
*   **`FlexBuffersImpl`**: Used to dynamically manage Graphic (`GraphicOutputBuffers`) and Linear (`LinearOutputBuffers`) outputs.
