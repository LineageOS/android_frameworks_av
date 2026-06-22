# Codec2 Component Base

## 1. System Implementation, Architecture & Behavior

### System Interactions
The `base` directory provides the foundational implementation for Codec2 components (codecs). It abstracts the complexities of the Codec2 API (`C2Component`, `C2ComponentInterface`) by providing a simplified, queue-based, and asynchronous state machine processing model. Classes in this directory interact heavily with the Android Stagefright foundation (`ALooper`, `AHandler`, `AMessage`) to handle work items on a dedicated background thread, relieving individual codec implementations from managing threading and concurrency.

### Component & Class Overviews
- **`SimpleC2Component`**: The core abstract base class for a Codec2 component. It manages the component lifecycle (init, start, stop, reset, release) and implements a thread-safe message queue for processing `C2Work` blocks. It also provides a multitude of highly optimized color format conversion utilities (e.g., YUV planar to YV12, P010, P210, RGBA1010102).
- **`SimpleC2Interface<T>`**: A template wrapper that implements `C2ComponentInterface` and forwards Codec2 config/query calls to a generalized implementation (often `C2InterfaceHelper`). It simplifies parameter declaration, tuning, and validation by grouping base parameters required by all components.

### Data Flow & Timing
Data flow is entirely asynchronous:
1. **Queuing**: `C2Work` objects (containing input buffers) are submitted via `queue_nb()` by the client.
2. **Buffering**: Work items are pushed to an internal thread-safe `WorkQueue`. A message is posted to the internal handler.
3. **Processing**: The internal `WorkHandler` thread (driven by `ALooper`) pops items from the queue and invokes the codec-specific abstract `process()` method.
4. **Output**: After processing, completed work is marked finished via `finish()` or `cloneAndSend()`. The component then notifies the client listener via `onWorkDone_nb()`.
*Sequence:* `queue_nb` -> `WorkQueue` -> `WorkHandler` (msg: `kWhatProcess`) -> `processQueue()` -> `process()` -> `finish()` -> `listener->onWorkDone_nb()`.

### State & Lifecycle Management
Lifecycle transitions are strictly managed and synchronized using an internal `mExecState` with the following states: `UNINITIALIZED`, `STOPPED`, `RUNNING`.
- **Initialization**: `onInit()` is invoked upon the first `start()` call or after `reset()`. Codec setup and resource allocation must happen here.
- **Teardown**: `onRelease()`, `onReset()`, and `onStop()` are called to pause, clear state, or dispose of the component.
- The `start`, `stop`, `reset`, and `release` API methods post synchronous messages (`postAndAwaitResponse`) to the handler thread to ensure thread-safe state transitions, preventing concurrent modifications while the codec is processing.

### Configurations
The `base` directory classes themselves do not expose runtime configuration parameters directly through `SimpleC2Component`. Instead, Codec2 configuration parameters are managed by the `SimpleC2Interface` wrapper and the underlying component-specific `C2InterfaceHelper` implementations. `SimpleC2Interface<void>::BaseParams` automatically populates the required baseline configurations (e.g., allocators, block pools, media types) that impact all derived codec components.

## 2. Requirements Mapping

### System Requirements
- Codecs must process asynchronous input without blocking the client calling thread.
- The base implementation must robustly handle lifecycle transitions, flush operations, and avoid memory leaks or orphaned `C2Work` items.
- The base must provide a generic and extensible parameter mapping and configuration layer.

### Guidelines for Safe Extension & Updates
- **Extension & Modification**: When creating new Codec2 components, inherit from `SimpleC2Component` and implement the abstract lifecycle and processing methods. Inherit from `SimpleC2Interface<void>::BaseParams` to initialize common Codec2 parameters.
- **Regression Prevention**: Do not modify the `WorkHandler` message loop or the `Mutexed` lock mechanisms unless absolutely necessary, as this is prone to race conditions and deadlocks. Maintain the semantic contracts of the `C2Component` API (e.g., non-blocking behavior of `_nb` suffixed methods).
