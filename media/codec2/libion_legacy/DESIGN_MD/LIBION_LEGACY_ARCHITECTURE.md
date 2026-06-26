# libion_legacy

## 1. System Implementation, Architecture & Behavior

### System Interactions
`libion_legacy` is a static C library that provides a userspace interface to the Linux kernel's ION memory allocator. It serves as a compatibility layer specifically maintained for media mainline modules (like Codec2). These modules must continue to function on devices dating back to Android S, which still rely on the ION allocator for shared memory (e.g., graphics and media buffers). Because the original `libion` has been deprecated and its operations turned into NOPs on newer Android releases, `libion_legacy` exists to preserve the working implementation for legacy hardware.

### Component & Class Overviews
- **`ion.c`**: The core implementation file. It translates the C API calls into `ioctl` system calls directed at `/dev/ion`. It abstracts the differences between older (legacy) and newer (modern) ION kernel interfaces (pre- and post-kernel 4.12).
- **`ion.h`**: The public API header exposing memory allocation, mapping, sharing, and synchronization functions.
- **Build System (`Android.bp`)**: Defines `libion_legacy` as a static library to minimize footprint (~4KB) and explicitly restricts its visibility to the media stack (`//frameworks/av/media/codec2:__subpackages__` and `//frameworks/av/media/module:__subpackages__`).

### Data Flow & Timing
Data flows from the client application down to the kernel driver via `ioctl`. Memory is allocated, a file descriptor (or handle) is returned to the user, and the memory can then be mapped into the process's address space or shared across IPC boundaries.

```mermaid
sequenceDiagram
    participant Client
    participant libion_legacy
    participant Kernel (ION)

    Client->>libion_legacy: ion_open()
    libion_legacy->>Kernel (ION): open("/dev/ion")
    Kernel (ION)-->>libion_legacy: fd
    libion_legacy-->>Client: fd

    Client->>libion_legacy: ion_alloc_fd(fd, len, heap_mask, ...)
    libion_legacy->>libion_legacy: ion_is_legacy(fd)
    alt First Call (Version Unknown)
        libion_legacy->>Kernel (ION): ion_free(fd, 0) [Dummy IOCTL]
        Kernel (ION)-->>libion_legacy: -ENOTTY (Modern) or Error (Legacy)
        libion_legacy->>libion_legacy: atomic_store(g_ion_version)
    end

    alt Modern Kernel
        libion_legacy->>Kernel (ION): ioctl(ION_IOC_NEW_ALLOC)
    else Legacy Kernel
        libion_legacy->>Kernel (ION): ioctl(ION_IOC_ALLOC)
        libion_legacy->>Kernel (ION): ioctl(ION_IOC_SHARE)
        libion_legacy->>Kernel (ION): ioctl(ION_IOC_FREE)
    end
    Kernel (ION)-->>libion_legacy: buffer_fd
    libion_legacy-->>Client: buffer_fd

    Client->>libion_legacy: ion_close(fd)
    libion_legacy->>Kernel (ION): close(fd)
```

### State & Lifecycle Management
The library is largely stateless, meaning resource and lifecycle management (memory allocation, freeing, fd closures) is delegated to the calling client and the kernel.
- **Internal State:** The only internal state is `g_ion_version`, an `atomic_int` used to cache the kernel's ION ABI version (`ION_VERSION_UNKNOWN`, `ION_VERSION_MODERN`, or `ION_VERSION_LEGACY`).
- **Initialization/Teardown:** Clients initialize a session by calling `ion_open()`, which yields a file descriptor to `/dev/ion`. Teardown requires calling `ion_close(fd)`. Individual allocations are managed via `ion_alloc_fd()` (or `ion_alloc`) and must be paired with `close()` (or `ion_free()`).

### Configurations
The `libion_legacy` component does not have any system-level configurations (e.g., system properties, environment variables, or config files). All operational configurations are provided as parameters to the API calls on a per-allocation basis:
- **`heap_mask`**: Specifies which ION heaps (e.g., system, contiguous, DMA) to allocate from. Its availability is dependent on the underlying kernel driver.
- **`flags`**: Defines memory properties such as caching behaviors.
- **`align`**: Determines the byte alignment requirement of the allocated memory.

## 2. Requirements Mapping

### System Requirements
- **Legacy Compatibility:** The system must continue to support ION memory allocations for Android S (and older) devices through the mainline media modules.
- **Isolation:** The legacy code must not be exposed to or used by new Android components. The build system enforces this via visibility rules.

### Component & Class Requirements
- **`libion_legacy` Library:** Must provide a drop-in replacement for the original `libion` APIs. It must safely detect the underlying kernel ION ABI and route requests to the correct `ioctl` command.
- **Invariants:** The atomic version check must only probe the kernel once to avoid `ioctl` overhead on every allocation.

### Interface Requirements
- **API Contracts:** Functions like `ion_alloc_fd` require a valid file descriptor from `ion_open`. Configuration parameters (e.g., `heap_mask`, `flags`) are passed directly to the kernel to determine the type of memory allocated (e.g., contiguous, DMA, system).
- **Error Handling:** The library translates negative returns from `ioctl` or `mmap` into standard negative `errno` values (e.g., `-EINVAL`, `-ENOTTY`) for the caller.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **No New Features:** This is a legacy snapshot. **Do not add new features or expand the API surface.** AI models and human developers must treat this codebase as frozen.
- **Bug Fixes Only:** Modifications should be strictly limited to fixing critical regressions or security vulnerabilities on older kernel versions.
- **Keep Static:** The library must remain a `cc_library_static` to ensure that no dynamic library is placed on the device, which could be illegitimately linked by other system components.

### Regression Prevention
- **Preserve Visibility:** Do not modify the `visibility` array in `Android.bp` to include non-media components.
- **Kernel ABI Integrity:** The `ioctl` structures (e.g., `ion_allocation_data`, `ion_fd_data`, `ion_new_allocation_data`) must strictly map to the kernel headers defined in `kernel-headers`. Do not alter these structs, as it will corrupt the IPC boundary between userspace and the kernel.
- **Concurrency:** Ensure that any modifications to the version probing logic (`g_ion_version`) retain atomic operations (`memory_order_acquire` / `memory_order_release`) to prevent race conditions in multi-threaded media codecs.
