# Codec2 Allocators Documentation

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
The allocators module resides mainly in `C2Allocator*.cpp` and their respective headers. It implements the `C2Allocator` interface for different Android memory backends.
- **`C2AllocatorGralloc` / `C2AllocatorAhwb`**: Allocates memory using Android's Gralloc hardware abstraction layer and `AHardwareBuffer` APIs. Designed for graphic buffers, video frames, and surfaces.
- **`C2AllocatorIon`**: Interfaces directly with `/dev/ion` for contiguous physical memory allocations or generic cached/uncached CPU memory buffers.
- **`C2DmaBufAllocator`**: The modern replacement for ION, utilizing `/dev/dma_heap/system`. It handles standard DMA-BUF heaps as dictated by Android's GKI requirements.
- **`C2AllocatorBlob`**: A simple contiguous memory allocator, typically used for small, non-hardware-accelerated allocations.

### System Interactions
Allocators do not exist in a vacuum. They are instantiated by the `C2PlatformAllocatorStoreImpl` (see `C2Store.cpp`). Once created, they are passed to `C2BlockPool` implementations, which then utilize the `allocate()` methods to fetch memory handles (`C2Handle`). The resulting handles are then mapped into the process's virtual address space using `map()` when CPU access is required (e.g., software encoding/decoding).

### State & Lifecycle Management
- **Initialization**: Allocators query system properties and the `C2ComponentStore` to determine their constraints, such as minimum alignment, block sizes, and heap masks. This establishes the allocation limits during construction.
- **Teardown**: Allocators have a lifespan tied to the `C2PlatformAllocatorStoreImpl` singleton. Handles they generate (`C2Handle`) manage their own lifecycle via reference counting. When the last reference to a handle drops, it invokes the appropriate OS teardown (e.g., closing DMA-Buf FDs or freeing Gralloc buffers).

### Configurations
- `debug.c2.use_dmabufheaps` (int32): Overrides default allocator selection to force the use of DMA-BUF heaps over ION when system heaps are available.
- `debug.stagefright.c2-poolmask` (int32): Configures the bitmask of allowed linear allocators (e.g., ION vs BLOB).
- `media.c2.dmabuf.padding` (uint32): Appends padding bytes to the requested capacity in ION and DMA-BUF allocations to mitigate alignment restrictions on certain vendor implementations. Maximum padding is constrained to avoid overflow.
- `ro.com.android.media.swcodec.ion.heapmask` (int32): Defines the default ION heap mask applied when allocating ION memory for software codecs.
- `ro.com.android.media.swcodec.ion.flags` (int32): Defines the default ION allocation flags for software codecs.
- `ro.com.android.media.swcodec.ion.align` (uint32): Defines the default ION allocation alignment for software codecs.

---

## 2. Requirements Mapping

### Class Requirements
- **`C2AllocatorGralloc`**: Must support locking memory for CPU access using `GraphicBufferMapper` and handle YUV format-specific stride calculations.
- **`C2AllocatorIon` / `C2DmaBufAllocator`**: Must accurately map Codec2's `C2MemoryUsage` flags (e.g., CPU_READ, CPU_WRITE) to the backend-specific flags (e.g., ION cache coherency flags or DMA-BUF heap attributes).

### Interface Requirements
- `id()`: Must return the globally unique `id_t` for the allocator type.
- `allocate(uint32_t capacity, C2MemoryUsage usage, C2ConstGraphicBlock *block)`: Must return `C2_OK` and populate the block upon success, or return `C2_NO_MEMORY` / `C2_BAD_VALUE` appropriately.
- `map()` / `unmap()`: Must lock/unlock memory safely, respecting CPU caching requirements (flush/invalidate) to ensure data consistency between hardware accelerators and software.

---

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- When adding support for a new vendor-specific DMA-BUF heap, modify the `UsageMapperFn` mapping in `UseComponentStoreForDmaBufAllocator` (`C2Store.cpp`), not the allocator core itself, to maintain generic behavior.
- Ensure any new `C2Allocator` class accurately reports its capabilities in `traits()` so the `C2ComponentStore` can make informed decisions.

### Regression Prevention
- **FD Leaks**: Memory allocators rely heavily on file descriptors. Ensure that all `C2Handle` implementations explicitly `close()` their FDs in their destructors. Never duplicate FDs without transferring ownership safely.
- **Cache Coherency**: When touching `C2AllocatorIon` or `C2DmaBufAllocator` `map()` functions, do not accidentally remove `dma_buf_sync` or ION cache synchronization ioctls. Removing these will lead to subtle video corruption in software codecs due to stale CPU caches.
