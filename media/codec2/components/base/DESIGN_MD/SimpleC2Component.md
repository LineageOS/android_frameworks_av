# SimpleC2Component

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
`SimpleC2Component` implements the `C2Component` interface and provides a thread-safe, message-driven architecture for handling codec tasks. It acts as an abstraction layer over raw Codec2 APIs, handling queue management, block pool allocations, and state transitions.

Additionally, this file provides a robust suite of C++ helper functions for pixel format conversions (e.g., `convertYUV420Planar16ToRGBA1010102`, `convertP010ToYUV420Planar16`), which leverage optimized SIMD routines (like libyuv) when available.

### Data Flow & Timing
- The component maintains a `WorkQueue` structure internally protected by a `Mutexed` lock.
- Clients call `queue_nb()` to submit a list of `C2Work`.
- `queue_nb()` places the work into the `WorkQueue` and triggers the `WorkHandler` (`AHandler`) running on a separate `ALooper` thread.
- The `WorkHandler` calls `processQueue()`, which retrieves the work, fetches appropriate output blocks via `BlockingBlockPool`, and then calls the virtual `process()` method which derived codecs must implement.
- Upon completion, the codec calls `finish()` or `cloneAndSend()`, routing the `C2Work` back to the registered `C2Component::Listener`.

### State & Lifecycle Management
The internal execution state (`mExecState`) tracks the component lifecycle across three states:
- `UNINITIALIZED`: The initial state. A call to `start()` triggers `onInit()`.
- `STOPPED`: The component is configured but not processing. `stop()` transitions to this state and triggers `onStop()`.
- `RUNNING`: The component is actively processing work.

The methods `flush_sm()` and `drain_nb()` handle buffer flushing and EOS signaling. Flush operations increment a generation counter to invalidate pending asynchronous work.

### Configurations
`SimpleC2Component` does not have any configurations of its own. It relies entirely on the configuration parameters defined and managed by the `C2ComponentInterface` (typically wrapped by `SimpleC2Interface`) to dictate its operational context (such as input/output formats and allocators).

## 2. Requirements Mapping

### Component & Class Requirements
- **Thread Safety**: The base class must insulate derived codec implementations from thread synchronization concerns. The virtual methods `onInit()`, `process()`, `drain()`, etc., are guaranteed to be called sequentially on the worker thread.
- **Resource Allocation**: The component manages the default output block pool (`mOutputBlockPool`) and ensures it is fetched safely before `process()` is called.

### Interface Requirements
- `process(const std::unique_ptr<C2Work> &work, const std::shared_ptr<C2BlockPool> &pool)`: Must be implemented by the subclass to perform actual encoding/decoding.
- `onInit()`, `onStop()`, `onReset()`, `onRelease()`, `onFlush_sm()`: Must cleanly initialize and tear down internal third-party codec states.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- Developers building new components must inherit from `SimpleC2Component` and implement all pure virtual methods.
- Inside `process()`, developers should not block indefinitely. If a work item cannot be completed immediately (e.g., waiting for reference frames), the subclass must track it internally and call `finish()` later using the `frameIndex`.

### Regression Prevention
- The `WorkHandler` is tightly coupled to the component's state machine. Do not introduce new synchronous calls that wait for the `WorkHandler` from within the `WorkHandler` thread, as this will immediately deadlock.
- Changes to color conversion logic must be strictly verified against CTS tests, as these routines handle very specific stride, width, and height alignments.
