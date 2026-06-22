# GraphicsTracker Documentation

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
`GraphicsTracker` (along with its legacy counterpart `LegacyGraphicsTracker`) manages the allocation, dequeuing, and recycling of `AHardwareBuffer`s backed by a `BufferQueue`. It is fundamentally tied to an AIDL `C2BlockPool` on the HAL side.

### System Interactions
- **Allocation Delegation:** When the HAL requests a new buffer via `IGraphicBufferAllocator`, the request flows into `GraphicsTracker::allocate()`. The tracker interacts with the `Surface` (or `IGraphicBufferProducer`) to dequeue an available slot and allocates the `AHardwareBuffer`.
- **Render & Display:** When a decoded block needs to be shown on screen, `GraphicsTracker::render()` queues the buffer back to the producer.
- **Event Notification:** The tracker manages waitable file descriptors (`pipe2()`) to signal the HAL when new buffers are ready to be allocated or when the lifecycle terminates.

### Data Flow & Timing
1. **Allocate:** The HAL requests an allocation. `GraphicsTracker` dequeues a buffer from the `BufferQueue` and wraps it in a `BufferItem`.
2. **Process:** The codec writes data into the buffer.
3. **Render:** The HAL/Framework requests rendering. `GraphicsTracker` maps the block to its corresponding `BufferItem` and calls `queueBuffer` on the `Surface`.

### Configurations
- **Max Dequeue Count (`maxDequeueCount`)**: Sets the maximum number of buffers that can be dequeued at any time.
  - **Operational Impacts**: Limits `mDequeueable`. Controls buffer flow and prevents stalling the graphics pipeline. If misconfigured, the tracker may either starve the codec or deadlock the surface.
  - **Dependencies**: Tightly coupled with the `IGraphicBufferProducer` configuration (which also enforces a max dequeue limit). Reconfiguring it requires locking `mConfigLock` and successfully updating the producer.

### State & Lifecycle Management
- **1-to-1 Mapping:** The lifecycle of a `GraphicsTracker` is strictly tied to a single HAL `BlockPool`.
- **Destruction:** When the block pool is destroyed or reset, `stop()` or `onRequestStop()` is invoked. The tracker closes the pipes, unblocks any waiting threads, and refuses further allocations.

## 2. Requirements Mapping

### System Requirements
- **Max Dequeue Enforcement:** The Android framework relies on strict adherence to the maximum dequeue limit (`maxDequeueCount`). The tracker must prevent allocating beyond this limit to avoid deadlocking the graphics pipeline.

### Component & Class Requirements
- **Buffer Recycling:** The tracker caches `BufferItem` instances. It must correctly increment and decrement `mDequeueable` counts and use condition variables (`mCV`) to throttle requests.

### Interface Requirements
- `allocate()`, `deallocate()`, and `render()` must map standard Android graphics parameters (width, height, format, usage) and fences transparently to the underlying `Surface`.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Cache Modifications:** The `BufferCache` internal struct manages the actual map of buffers. If you change how slots or buffer IDs are managed, ensure that both `mCacheLock` and the global `mLock` are acquired in the correct order to prevent deadlocks (typically global lock first, then cache lock).
- **Waitable FDs:** The read/write pipe mechanism for signaling the HAL relies on `poll()`. Do not write extraneous bytes to the pipe; strictly one byte per allocatable buffer.

### Regression Prevention
- **Lock Ordering:** The `mConfigLock` is used for high-level surface reconfiguration, while `mLock` protects internal state. Always lock `mConfigLock` before `mLock`.
- **State Invariants:** Ensure that `mTotalDequeued` exactly tracks the number of buffers actively held by the codec. A leak here will quickly freeze playback as the tracker will refuse to allocate more.
