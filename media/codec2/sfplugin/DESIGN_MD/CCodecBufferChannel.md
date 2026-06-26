# CCodecBufferChannel Implementation Details

## 1. Architectural & Behavioral Overview

### Configurations
`CCodecBufferChannel` reacts to several dynamic configurations and parameters that alter its buffer handling:
*   **Pipeline Delays (`C2ActualPipelineDelayTuning`, `C2PortActualDelayTuning`)**: Read during `start()`. Dictates the maximum number of in-flight frames the `PipelineWatcher` will allow before blocking input. High delays allow deeper queues; low delays force immediate processing.
*   **Secure Mode (`C2SecureModeTuning`)**: Determines if the component is in secure playback mode. Changes buffer routing to use memory dealers and `ICrypto` if secure decoding is active, and toggles whether encryption metadata is sent along with buffers.
*   **Meta Mode (`setMetaMode`)**: Alters how graphic buffers are passed (e.g., passing ANW buffers).
*   **Tunneled Mode**: Modifies rendering logic to bypass standard surface rendering, relying on the hardware decoder's direct connection to the display.

### Component Overviews
The following classes reside within the `CCodecBufferChannel` component (either defined locally or closely coupled):
*   **`CCodecBufferChannel`**: The core data plane counterpart to `CCodec`. It manages the actual flow of media buffers into and out of the Codec 2.0 component, handles buffer allocation, memory pooling, encryption/decryption routines, and surface rendering synchronization. It inherits from `BufferChannelBase`.
*   **`QueueSync` and `QueueGuard`**: Nested synchronization classes inside `CCodecBufferChannel` used to manage state transitions and prevent race conditions when the pipeline is flushed or stopped.
*   **`PipelineWatcher`**: Tracks in-flight buffers queued to the hardware, measuring pipeline delay and preventing memory exhaustion by throttling input if the configured pipeline depth is exceeded.
*   **`FrameReassembler`**: Handles the reassembly of fragmented input buffers into complete frames when required by the codec component.
*   **`InputSurfaceWrapper`**: A helper class that interfaces with a graphic buffer source (like Camera or MediaCodec encoders) to automatically feed input buffers into the codec.

### System & Component Requirements
*   **System Requirements**: The system must provide sufficient memory resources for `mBlockPools` and consistent `MediaCodec` execution. Display rendering depends on accurate presentation fences from SurfaceFlinger.
*   **Component Requirements**: The C2 HAL component must process frames within expected delay bounds and properly return `C2Work` asynchronously via `onWorkDone`.
*   **Class Requirements**: `CCodecBufferChannel` must maintain strict thread-safety during flush, stop, and release. Latency must be continuously monitored via `PipelineWatcher`. It must track and limit the number of in-flight buffers to prevent memory exhaustion.
*   **Interface Requirements**: It must implement `BufferChannelBase` robustly, accurately passing `MediaCodecBuffer` to the C2 component in `C2Work` chunks, translating presentation timestamps (`mediaTimeUs`), and gracefully dealing with encrypted streams (`MediaDrm` / `ICrypto`).

### System Interactions
*   **`MediaCodec`**: Interacts with the buffer channel to respond to buffer enqueue/dequeue requests from the application level (e.g., `queueInputBuffer`, `renderOutputBuffer`).
*   **Codec 2.0 Component (`C2Component`)**: The channel queues `C2Work` items containing input buffers down to the HAL and receives processed `C2Work` items containing output buffers via asynchronous callbacks.
*   **Surface (Output)**: Interfaces with Android's graphics system (`ANativeWindow` / `IGraphicBufferProducer`) to track frame rendering times, handle frame drops, and release rendered buffers.
*   **`MediaDrm` / `ICrypto`**: Handles secure playback by decrypting or attaching encrypted buffers before feeding them to secure Codec 2.0 components.

### Data Flow & Timing
`CCodecBufferChannel` operates asynchronously. The data flow decouples the application's framework thread from the hardware HAL's processing thread.

Timing is strictly managed via the `std::deque<TrackedFrame>` mechanism:
*   **Input Timing:** When an input buffer is queued, its `mediaTimeUs` (presentation timestamp) is recorded.
*   **Pipeline Delay:** `PipelineWatcher` measures the exact `Clock::duration` between when `queue` is called and when `onWorkDone` fires, updating metrics.
*   **Output Rendering Timing:** When `renderOutputBuffer` is called with a specific presentation time, the channel schedules the buffer with the Surface. It optionally waits on a `presentFence` to record the exact nanosecond the display hardware latched the frame.

#### Enqueue / Dequeue Sequence
Below is the asynchronous workflow demonstrating how buffers are queued, processed by the hardware, and returned to the application.

```mermaid
sequenceDiagram
    participant App as MediaCodec (App)
    participant Channel as CCodecBufferChannel
    participant Watcher as PipelineWatcher
    participant HAL as Codec 2.0 HAL
    participant Surface as Output Surface

    App->>Channel: queueInputBuffer(MediaCodecBuffer)
    activate Channel
    Channel->>Channel: Acquire QueueGuard
    Channel->>Channel: Wrap in C2LinearBlock/C2GraphicBlock
    Channel->>Watcher: Register frame tracking & timestamp
    Channel->>HAL: mComponent->queue(C2Work)
    deactivate Channel

    Note over HAL: Hardware processes the buffer asynchronously...

    HAL->>Channel: onWorkDone(C2Work)
    activate Channel
    Channel->>Watcher: Extract tracking info & calculate delay
    Channel->>Channel: Convert C2Buffer back to MediaCodecBuffer
    Channel->>App: Callback: onInputBufferDone / onOutputBufferAvailable
    deactivate Channel

    App->>Channel: renderOutputBuffer(MediaCodecBuffer)
    activate Channel
    Channel->>Surface: Queue buffer to ANativeWindow
    Channel->>Channel: Register surface latch/present timestamp
    deactivate Channel
```

## 2. State & Lifecycle Management

### State Management
Buffer management involves multiple heavily-guarded states and structures:
*   **`mInput` / `mOutput` (Mutex-Protected):** These structs hold the available input and output slots, dictating the size of the active pipeline.
*   **`QueueSync` and `QueueGuard` Custom Synchronization:**
    *   This is a custom mechanism built to prevent race conditions during state transitions (e.g., from `RUNNING` to `STOPPED` or `FLUSHED`).
    *   *Algorithm:* `QueueSync` maintains an internal counter. When the codec is `RUNNING`, threads can acquire a `QueueGuard`. If `stop()` or `flush()` is called on the main thread, it invokes `QueueSync::stop()`, which waits on a condition variable until all active `QueueGuard` instances are destroyed (i.e., all active buffer queuing operations finish). This guarantees that no thread will accidentally queue a buffer to the HAL *after* a flush command has been issued.
*   **Pipeline Tracking (`PipelineWatcher`):**
    *   *Algorithm:* Every time a buffer is queued to the HAL, its index is stored in an internal `std::map<uint64_t, Clock::time_point>` along with the timestamp. When `onWorkDone` fires, the index is removed. If the map size exceeds the configured pipeline depth, `CCodecBufferChannel` blocks `MediaCodec` from queuing more inputs.
*   **Frame Tracking & Surface Latching:**
    *   Uses `std::deque<TrackedFrame>` to monitor presentation timestamps. For output rendering, it interacts with Window Manager/SurfaceFlinger to track frame latches.

### Class Lifecycle

#### Initialization
*   **`setComponent`**: Links the channel to the C2 component.
*   **`start()`**: Sets up the block pools (`mBlockPools`) based on allocator IDs requested by the HAL. It queries `C2PortActualDelayTuning`, `C2ActualPipelineDelayTuning`, and `C2SecureModeTuning` to determine the required number of input and output slots. It prepares the initial framework buffer slots (`prepareInitialInputBuffers`) and transitions `QueueSync` to `RUNNING`.

#### Teardown
*   **`stop()` / `flush()`**: Transitions `QueueSync` to `STOPPED` using `QueueSync::stop()`. Iterates through `mTrackedFrames` and the `PipelineWatcher` to forcefully drop or return all in-flight buffers to the application with `BUFFER_FLAG_EOS` or simply clears them depending on the teardown mode.
*   **`reset()`**: Stops queuing buffers, releases all buffer references, and clears internal maps.
*   **`release()`**: Fully destroys internal block pools and frees all remaining allocated resources.

## 3. Interface Usage & Configuration

### API Utilization
*   **`queueInputBufferInternal`**: Called when the app provides an input buffer.
    *   It acquires a `QueueGuard`. If `!isRunning()`, it rejects the buffer with an error.
    *   If the buffer is encrypted, it wraps it in a `C2LinearBlock` using `mDecryptDestination` and invokes `ICrypto` to decrypt it or passes the `C2EncryptionSubsampleStruct` to a secure HAL component.
    *   The buffer is packaged into a `C2Work` item. The `PipelineWatcher` is incremented.
    *   The `C2Work` is pushed via `mComponent->queue()`.
*   **`onWorkDone`**: The asynchronous callback from the C2 HAL.
    *   Extracts the output `C2Buffer` from the returned `C2Work`.
    *   It matches the returned `C2Work::worklets` to the original input buffer index.
    *   It converts the `C2Buffer` into a standard `MediaCodecBuffer`. If format changes occurred in the stream, it updates the `mOutputFormat` internally and triggers a `MediaCodec::INFO_OUTPUT_FORMAT_CHANGED` event.
*   **Error Handling**: The function `toStatusT()` translates HAL errors (`c2_status_t`) to framework errors (`status_t`). If `mComponent->queue()` returns an error, it is intercepted and signaled back via `CCodecCallback::onError()`.



## Guidelines for Safe Extension & Updates

### Extension & Modification
*   **Buffer Packaging:** Any new buffer types (e.g., new dynamic metadata structures or encrypted formats) must be explicitly handled inside `queueInputBufferInternal`. Ensure they are correctly mapped into `C2LinearBlock` or `C2GraphicBlock` before queuing to `C2Work`.
*   **Data Translation:** Output metadata parsing (like HDR or color aspects changes) must be cleanly extracted during `onWorkDone` and pushed to `mOutputFormat` so the `MediaCodec` framework receives the `INFO_OUTPUT_FORMAT_CHANGED` message.

### Regression Prevention
*   **Synchronization Locks (`QueueSync`):** Never bypass the `QueueGuard` mechanism. The `flush()` and `stop()` routines explicitly rely on `QueueSync` to drain in-flight operations. Bypassing this will cause use-after-free exceptions in the hardware.
*   **Tracking Timestamps:** `PipelineWatcher` limits and `mTrackedFrames` (which map input `mediaTimeUs` to output indices) must be kept strictly synced. A failure to register an input frame will cause a crash when the HAL returns an unknown worklet index.
