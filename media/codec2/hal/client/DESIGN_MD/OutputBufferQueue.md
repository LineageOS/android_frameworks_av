# OutputBufferQueue Documentation

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
`OutputBufferQueue` (defined in `codec2/hidl/output.h`) manages a `BufferQueue` and the associated graphic blocks for HIDL-based Codec2 components. It ensures consistent ownership of graphic blocks, particularly during complex scenarios such as output surface changes (e.g., when a user resizes a video playback window).

### System Interactions
- **Surface Transitions:** When the Android framework updates the rendering surface (`setSurface`), `OutputBufferQueue::configure()` migrates existing graphic blocks from the old surface to the new surface.
- **Buffer Rendering:** When the framework dictates that a decoded frame should be displayed, it calls `outputBuffer()`, which wraps `IGraphicBufferProducer::queueBuffer()`.
- **Synchronization:** It manages `C2SurfaceSyncMemory` to synchronize the state between the codec process and the client process.

### Configurations
- **Max Dequeue Buffer Count (`maxDequeueBufferCount`)**: Configured when binding to a surface. Sets the maximum number of buffers that can be concurrently dequeued.
  - **Operational Impacts**: Prevents the codec from hoarding buffers. Enforced via `C2SurfaceSyncMemory`.
  - **Dependencies**: Depends on the consumer surface's capabilities and the codec's buffer depth. It triggers updates to shared memory to synchronize limits across processes.

### State & Lifecycle Management
- **Configuration:** `configure()` binds the queue to a new `sp<Surface>`, setting a specific `generation` ID.
- **Runtime:** As the codec decodes, blocks are registered (`holdBufferQueueBlocks`). As they are rendered, `outputBuffer()` is called. Buffer release and attach events trigger `onBufferReleased()` and `onBufferAttached()`.
- **Teardown:** `stop()` terminates pending buffer operations and severs ties to the active surface.

## 2. Requirements Mapping

### Component & Class Requirements
- **Consistency:** Must maintain the invariant that a graphic block is only associated with one surface at a time.
- **Migration:** Must smoothly transfer unrendered blocks to a newly configured surface without causing glitches or leaks.

### Interface Requirements
- `outputBuffer` must accurately translate `C2ConstGraphicBlock` parameters to the underlying `IGraphicBufferProducer::QueueBufferInput` (or `SurfaceQueueBufferInput` with migration flags).
- Must safely track max dequeue limits and notify the HAL via shared memory if it changes.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding synchronization mechanisms:** If you need to add new synchronization barriers, insert them carefully within the `mMutex` critical section to ensure atomicity against concurrent `configure()` calls.

### Regression Prevention
- **Deadlocks:** Avoid calling external blocking APIs while holding `mMutex` or `mOldMutex`.
- **Buffer Leaks:** Ensure that every block passed to `holdBufferQueueBlocks` is eventually either dequeued/rendered or dropped. Dropping a block must trigger the appropriate unregistration logic.
