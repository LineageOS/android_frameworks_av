# Codec2 Buffers Documentation

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
The buffer module manages the memory lifecycles for blocks of data moving through Codec2 components.
- **`C2BasicLinearBlockPool` / `C2BasicGraphicBlockPool`**: Straightforward unpooled block providers. Every request results in a direct call to the underlying `C2Allocator`.
- **`C2PooledBlockPool`**: A caching pool that recycles memory blocks. When a `C2Block` goes out of scope, it is returned to the pool rather than being destroyed, massively reducing reallocation overhead.
- **`C2BufferQueueBlockPool`**: Interfaces with Android's graphics `BufferQueue`. Allows encoders or video decoders to directly dequeue and enqueue blocks to Surface objects.
- **`C2IgbaBlockPool`**: Backed by `IGraphicBufferAllocator`, bridging the gap between AIDL hardware buffer allocation and the Codec2 block system.

### System Interactions & Data Flow
```mermaid
sequenceDiagram
    participant Component
    participant C2BlockPool
    participant C2Allocator
    Component->>C2BlockPool: fetchGraphicBlock(width, height)
    alt Cache Hit
        C2BlockPool-->>Component: return Cached C2Block
    else Cache Miss
        C2BlockPool->>C2Allocator: allocate(capacity)
        C2Allocator-->>C2BlockPool: C2Handle
        C2BlockPool-->>Component: return New C2Block
    end
    Note over Component: Processes video frame
    Component->>Component: block goes out of scope
    Component->>C2BlockPool: ~C2Block triggers return to pool
```

### State & Lifecycle Management
- **Reference Counting**: Blocks use `std::shared_ptr` to manage lifetimes. The pool retains weak references to track active blocks.
- **Teardown**: A pool flushes its cached blocks when it detects that memory pressure is high or when the pool itself is destroyed. For BufferQueue pools, teardown involves canceling buffers back to the `IGraphicBufferProducer`.

### Configurations
- `debug.codec2.stop_hal_before_surface` (bool): If false, allows `C2BufferQueueBlockPool` to defer its teardown until after the component halts.
- `debug.codec2.bqpool_dealloc_after_stop` (int32): If non-zero (and `stop_hal_before_surface` is false), explicitly defers the BufferQueue pool deallocation after a component stop. This mitigates surface disconnection race conditions.

---

## 2. Requirements Mapping

### Class Requirements
- **`C2PooledBlockPool`**: Must enforce a limit on cached buffers to avoid out-of-memory (OOM) conditions. It must differentiate between blocks currently in use by the component and those ready for reuse.
- **`C2BufferQueueBlockPool`**: Must track Generation IDs to ensure that buffers dequeued from an old Surface are not erroneously queued to a new Surface.

### Interface Requirements
- `fetchGraphicBlock()` / `fetchLinearBlock()`: Must honor timeout arguments (`waitableFd`) and block until memory is available if the pool is exhausted.
- **Error Handling**: Return `C2_TIMED_OUT` if memory cannot be allocated within the specified timeout. Return `C2_BLOCKING` if a non-blocking request cannot immediately be fulfilled.

---

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- When adding new pool types, extend `C2BlockPool`. Be sure to implement the `fetch` methods meticulously, ensuring you properly wrap the `C2Handle` inside a `C2GraphicBlock` or `C2LinearBlock`.
- Modifying `C2PooledBlockPool` cache eviction logic must be accompanied by thorough performance testing, as overly aggressive eviction defeats the purpose of pooling, while lazy eviction causes OOMs.

### Regression Prevention
- **Dangling References**: Never hold raw pointers to `C2Block` contents. Always rely on the mapped pointers provided by `C2GraphicView` and `C2WriteView`.
- **Buffer Queue State**: When modifying `C2BufferQueueBlockPool`, ensure that `cancelBuffer()` is called in all failure branches. Leaking a dequeued buffer will inevitably freeze the graphics pipeline.
