# The Stagefright Bridge (`CCodec`)

`CCodec` is the massive translation layer (plugin) inside `libstagefright` that bridges the legacy, synchronous Java `MediaCodec` APIs with the modern, asynchronous Codec2 framework.

---

## 1. Architectural Translation Layer

`MediaCodec` expects a state-oriented, push-pull architecture where it explicitly requests input and output buffers. Codec2, however, expects a functional, transactional pipeline (`C2Work`).

`CCodec` resolves this mismatch using two primary classes:
*   **`CCodec`**: Handles the top-level API translations, lifecycle states, format mapping, and thread management.
*   **`CCodecBufferChannel`**: Manages the actual payload queues, graphic surface synchronization, and memory block allocations.

---

## 2. Configuration Mapping (`CCodecConfig`)

Android applications configure codecs using `MediaFormat`, which is a string-based dictionary (e.g., `KEY_WIDTH`, `KEY_BIT_RATE`).

1.  **Translation Phase**: `CCodecConfig` intercepts the `MediaFormat` keys and translates them into strongly-typed Codec2 parameters (`C2Param`).
2.  **Reflection**: It relies heavily on the `C2ParamReflector` to match string keys to standard `C2Config` indices.
3.  **Application**: It packages these parameters and pushes them down to the `C2ComponentInterface` via `config()`.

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

## 4. Native Codec2 InputSurface

In legacy designs, `CCodec` relied on `C2OMXNode` wrappers and `IGraphicBufferSource` interfaces which introduced unwanted IPC latency. The modern framework eliminates this by utilizing direct HAL interfaces (supported only on **C2AIDL**):
*   **`IInputSurface`** & **`IInputSurfaceConnection`**
*   **`IInputSink`**

This allows the Camera Server or other producers to queue input frames directly into the codec process, supporting both persistent and non-persistent surfaces securely without the middleman overhead. Note that `IInputSurface` and related native interfaces are exclusively supported under the modern C2AIDL HAL backend.

---

## 5. Buffer Lifecycle in MediaCodec

To support the transition from the legacy `MediaCodecBuffer` to the modern `Codec2Buffer` hierarchy, `CCodec` manages the following lifecycle structures internally:
*   **Buffer Handlers**: Input buffers are categorized into subclasses like `SlotInputBuffers`, `LinearInputBuffers`, and `GraphicInputBuffers` based on payload.
*   **`FlexBuffersImpl`**: Used to dynamically manage Graphic (`GraphicOutputBuffers`) and Linear (`LinearOutputBuffers`) outputs.
