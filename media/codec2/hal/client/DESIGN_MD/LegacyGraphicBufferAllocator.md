# LegacyGraphicBufferAllocator Documentation

## 1. System Implementation, Architecture & Behavior

### Component Overview
`LegacyGraphicBufferAllocator` implements the AIDL `IGraphicBufferAllocator` interface (`BnGraphicBufferAllocator`) but specifically bridges to older `IGraphicBufferProducer` instances. It wraps a `LegacyGraphicsTracker` to perform the actual allocation and tracking.

### System Interactions
- Serves as the compatibility layer for older graphics pipelines (e.g., legacy `Surface` and `IGraphicBufferProducer` implementations) while still exposing a modern AIDL interface to the Codec2 HAL.
- Defers all complex synchronization and tracking to `LegacyGraphicsTracker`.

### Configurations
- **Max Dequeue Buffer Count (`maxDequeueBufferCount`)**: Determines the maximum number of buffers that can be concurrently dequeued from the underlying `LegacyGraphicsTracker`.
  - **Operational Impacts**: Dictates the allocation limit before blocking or returning an error.
  - **Dependencies**: Depends on the underlying legacy `IGraphicBufferProducer`.

### State & Lifecycle Management
- Created via `CreateLegacyGraphicBufferAllocator()`.
- Its lifecycle is tightly coupled to the codec instance requiring legacy graphic block allocation.

## 2. Requirements Mapping

### Component Requirements
- Must provide identical IPC semantics to `GraphicBufferAllocator`, ensuring that the Codec2 HAL does not need to know whether it is talking to a modern or legacy graphics stack.

### Interface Requirements
- Uses `IGraphicBufferProducer::QueueBufferInput` instead of modern surface queue inputs.

## 3. Guidelines for Safe Extension & Updates
- Treat this class as mostly frozen. Updates should only be made to fix critical bugs or adapt to changes in the `IGraphicBufferAllocator` AIDL interface.
- Favor migrating systems to the modern `GraphicBufferAllocator` rather than adding features here.
