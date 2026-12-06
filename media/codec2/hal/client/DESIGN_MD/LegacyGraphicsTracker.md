# LegacyGraphicsTracker Documentation

## 1. System Implementation, Architecture & Behavior

### Component Overview
`LegacyGraphicsTracker` handles the allocation, dequeue tracking, and rendering of `AHardwareBuffer`s for legacy graphic configurations. It is analogous to `GraphicsTracker` but operates on `IGraphicBufferProducer` rather than modern `Surface` objects.

### System Interactions
- Interacts with `IGraphicBufferProducer` to `dequeueBuffer`, `queueBuffer`, and `cancelBuffer`.
- Maps internal `BufferItem` tracking using explicit `slotId`s, as legacy buffer queues heavily rely on tracking buffer slots rather than abstract buffer IDs.

### Configurations
- **Max Dequeue Count (`mMaxDequeue`)**: Specifies the limit for concurrently dequeued buffers from the `IGraphicBufferProducer`.
  - **Operational Impacts**: Restricts `mDequeueable` buffers. Directly affects how many buffers the codec can process in parallel without rendering them.
  - **Dependencies**: Depends on the legacy `IGraphicBufferProducer` and the consumer's capabilities.

### State & Lifecycle Management
- Maintains a `BufferCache` that tracks buffers by `slotId`.
- Features block/unblock mechanisms for specific slots during deallocation or rendering.

## 2. Requirements Mapping

### Component Requirements
- Must prevent exceeding `mMaxDequeue` while accurately mapping HAL-requested `bufferId`s to internal BufferQueue `slotId`s.

### Interface Requirements
- Properly implements `pollForRenderedFrames` using `FrameEventHistoryDelta`, a requirement for legacy frame timing management.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- Be cautious when manipulating `mBlockedSlots`. Legacy buffer queues are notoriously prone to deadlocks if slots are locked and never released or if they are released out of order.

### Regression Prevention
- Changes should maintain exact binary compatibility and behavioral compatibility with older Android releases relying on `IGraphicBufferProducer`.
