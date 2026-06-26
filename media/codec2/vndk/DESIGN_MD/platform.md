# Codec2 Platform Documentation

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
The `platform/` directory bridges standard Codec2 interfaces with Android-specific graphic buffer mechanisms.
- **`C2BqBuffer`**: Adapts Android's `BufferQueue` paradigm to Codec2 blocks. This allows for zero-copy video decoding directly into surface queues (e.g., `SurfaceTexture`, `SurfaceView`).
- **`C2IgbaBuffer`**: Adapts the `IGraphicBufferAllocator` (IGBA) AIDL HAL to Codec2.
- **`C2SurfaceSyncObj`**: Handles fence synchronization across process boundaries. It ensures that GPU/Display hardware is finished with a buffer before the CPU attempts to encode/decode into it.

### System Interactions & Data Flow
1. **Dequeue**: A video decoder component requests a buffer. `C2BqBuffer` calls `dequeueBuffer` on the `IGraphicBufferProducer`.
2. **Fence Waiting**: `C2SurfaceSyncObj` extracts the sync fence FD from the dequeued buffer and either waits for it explicitly or passes it to the `C2GraphicBlock` so the codec can wait asynchronously.
3. **Queue**: Once the decoder fills the buffer, it is wrapped in a `C2Work` object and passed to the framework. The framework eventually calls `queueBuffer`, displaying the frame on screen.

### State & Lifecycle Management
- **Buffer Ownership**: Ownership transfers explicitly from the `BufferQueue` (producer) to the `C2BqBuffer` (codec context), and finally back to the `BufferQueue` (consumer) for display.
- **Teardown**: If a surface is destroyed or disconnected mid-decode, `C2BqBuffer` must detect the `DEAD_OBJECT` or `BAD_VALUE` error and cleanly release all locally held references to prevent the codec thread from hanging.

### Configurations
- This component currently does not expose any specific configuration parameters.

---

## 2. Requirements Mapping

### Class Requirements
- **`C2BqBuffer`**: Must translate Android `GraphicBuffer` objects into `C2GraphicAllocation` transparently.
- **`C2SurfaceSyncObj`**: Must not leak file descriptors. Every waitable FD must be explicitly waited on or closed.

### Interface Requirements
- `C2SurfaceSyncMemory`: Must efficiently share memory for synchronization statuses between the HAL process and the client process without excessive IPC.
- `C2IgbaBuffer` integration: Must conform strictly to the AIDL `IGraphicBufferAllocator` contract, mapping `allocate()` and `deallocate()` status codes to `c2_status_t`.

---

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Graphic APIs**: Modifying `C2BqBuffer` requires deep knowledge of `IGraphicBufferProducer`. Always test changes with both standard SurfaceViews and SurfaceTextures to ensure backward compatibility with older Android graphic pipelines.
- **Sync Fences**: When modifying sync fence logic, use `libsync` APIs properly. Do not blindly `close()` an FD if it has been passed to another layer that expects ownership.

### Regression Prevention
- **UI Tearing & Stutters**: Ignoring a sync fence (by discarding `C2Fence` objects or bypassing `C2SurfaceSyncObj`) will lead to UI tearing, where the codec writes over a buffer currently being scanned out by the display hardware.
- **Deadlocks in Surface Reconnection**: Codec2 must gracefully handle the case where an app changes the output Surface dynamically. Ensure `C2BqBuffer` correctly handles generation ID mismatches.
