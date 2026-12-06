# Codec2 VNDK Module Documentation

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
The `codec2/vndk` directory provides the fundamental platform-specific implementations and utility libraries for the Codec2 framework in Android. It acts as the bridge between standard Codec2 API requirements and Android's OS-level primitives.

The major architectural components reside in this directory:
- **Allocators (`C2Allocator*`)**: Memory allocation interfaces bridging Codec2 `C2Allocator` and Android hardware memory backends (Gralloc, ION, DMA-Buf, Blob, AHardwareBuffer).
- **BlockPools (`C2*BlockPool`)**: Memory pooling and caching strategies (e.g., `C2PooledBlockPool`, `C2BufferQueueBlockPool`) that reduce allocation overhead and manage buffer lifetimes across components.
- **Platform Store (`C2PlatformAllocatorStoreImpl`)**: The central registry responsible for discovering, caching, and serving different allocator types (ION, DMA-buf, Gralloc, Blob, BufferQueue, IGBA) to codec components.
- **Platform Buffers (`platform/`)**: Implementations of BufferQueue-backed (`C2BqBuffer`) and AHardwareBuffer-backed (`C2IgbaBuffer`) structures that interface with Android's graphics system.
- **Interface Utilities (`util/`)**: Reflection and dynamic parameter management (`C2InterfaceHelper`, `C2ParamUtils`) that simplify the implementation of robust Codec2 component interfaces.

### System Interactions & Data Flow
1. **Component Initialization**: When a Codec2 component starts, it requests an appropriate `C2BlockPool` via `GetCodec2BlockPool()` or `CreateCodec2BlockPool()`.
2. **Allocator Resolution**: The `C2PlatformAllocatorStoreImpl` resolves the requested allocator type (e.g., GRALLOC, ION) and caches singleton instances to ensure zero-copy semantics and minimize IPC across processes.
3. **Memory Allocation**: The selected `C2Allocator` uses the underlying platform APIs (e.g., `IGraphicBufferAllocator`, `/dev/ion`) to allocate physical memory and returns a handle.
4. **Buffer Lifecycle**: Buffers are wrapped in `C2Block` types. The `_C2BlockPoolCache` and specific pool implementations track references. When all component and client references to a block are released, the block is reclaimed by the `C2BlockPool` or destroyed.
5. **Configuration & Reflection**: Components use `C2InterfaceHelper` to expose dynamic parameters. The framework reflects on these to query supported ranges (`C2SupportedRange`, `C2SupportedFlags`) and configure settings safely.

### State & Lifecycle Management
- **Initialization**: Singletons like `C2PlatformAllocatorStoreImpl` are lazily initialized. Allocators themselves map their capabilities (usage flags, alignments, block sizes) on first instantiation based on the properties queried from the `C2ComponentStore`.
- **Teardown**: BlockPools maintain weak and strong references. When a component stops or is destroyed, the `C2BlockPool` cleans up associated blocks. The `_C2BlockPoolCache` listens for component death to proactively flush stale pools, preventing memory leaks in persistent processes (like mediaserver).
- **Thread Safety**: Central stores (`C2PlatformAllocatorStoreImpl`) use granular mutexes (`_mComponentStoreSetLock`, `gIonAllocatorMutex`, etc.) to protect map registries and allocator caching.

### Configurations
- `debug.c2.use_dmabufheaps` (int32): Overrides default allocator selection to force the use of DMA-BUF heaps over ION when system heaps are available.
- `debug.stagefright.c2-poolmask` (int32): Configures the bitmask of allowed linear allocators (e.g., ION vs BLOB).
- `media.c2.dmabuf.padding` (uint32): Appends padding bytes to the requested capacity in ION and DMA-BUF allocations to mitigate alignment restrictions on certain vendor implementations.
- `debug.codec2.stop_hal_before_surface` (bool) and `debug.codec2.bqpool_dealloc_after_stop` (int32): Control the timing of BufferQueue block pool teardowns, allowing deallocation to be deferred until after the component halts.
- `ro.com.android.media.swcodec.ion.*` (`heapmask`, `flags`, `align`): Determine the default memory constraints (heap mask, allocation flags, and byte alignment) applied when allocating ION memory for software codecs.

---

## 2. Requirements Mapping

### System Requirements
- **Hardware Abstraction**: Must decouple the generic Codec2 interface from specific Android vendor implementations (Gralloc, ION, DMABUF Heaps).
- **Zero-Copy Data Transfer**: The system must support passing handles (FDs) across binder boundaries without copying raw pixel or PCM data.
- **Backwards Compatibility**: Must fall back gracefully (e.g., fallback from DMA-buf to ION if DMABUF Heaps aren't present).

### Component & Class Requirements
- **`C2PlatformAllocatorStoreImpl`**: Must cache instantiated allocators. Must respect `debug.c2.use_dmabufheaps` property.
- **Allocators (`C2AllocatorGralloc`, `C2AllocatorIon`)**: Must implement standard `id()`, `traits()`, `allocate()`, and `map()`/`unmap()` methods. Must guarantee safe concurrent memory mapping for CPU access.
- **Block Pools (`C2PooledBlockPool` etc.)**: Must respect component ownership. Must efficiently recycle memory blocks to prevent allocation latency during real-time video encoding/decoding.

### Interface Requirements
- **`C2InterfaceHelper`**: Must safely validate incoming parameter requests against the defined `C2SupportedRange` and `C2SupportedValueSet`. Out-of-bounds configurations must return `C2_BAD_VALUE` or gracefully clamp values if explicitly permitted.
- **Error Handling**: Standard `c2_status_t` codes must be propagated (e.g., `C2_NO_MEMORY` for allocation failures, `C2_CORRUPTED` for transaction failures).

---

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding New Allocators**:
  1. Implement the `C2Allocator` interface.
  2. Register the ID in `C2PlatformAllocatorStore::id_t`.
  3. Add the caching logic in `C2PlatformAllocatorStoreImpl::fetchAllocator()`.
- **Modifying Buffer Logic**: When changing `platform/C2BqBuffer` or `C2IgbaBuffer`, ensure that Fence passing logic (syncfds) is correctly maintained to avoid UI tearing or graphics pipeline stalling.
- **Updating Utilities**: Changes in `util/C2InterfaceHelper` are high-risk. Ensure reflection offsets and template types remain tightly packed and aligned.

### Regression Prevention (Critical Invariants)
- **Lock Ordering**: To avoid deadlocks in `C2PlatformAllocatorStoreImpl`, always acquire specific allocator mutexes (e.g., `gIonAllocatorMutex`) *after* releasing or independently of the global component store locks.
- **Memory Leaks**: Do not introduce cyclic dependencies between `C2BlockPool`, `C2Component`, and `C2Allocator`. Use `std::weak_ptr` for caches (`_C2BlockPoolCache::mBlockPools`).
- **ABI Stability**: Classes under `include/` and `internal/` must not change memory layout incompatibly unless the VNDK version is incremented. Maintain HIDL and AIDL compatibility when manipulating IPC boundaries (e.g., BufferPool versions `VER_HIDL` vs `VER_AIDL2`).
