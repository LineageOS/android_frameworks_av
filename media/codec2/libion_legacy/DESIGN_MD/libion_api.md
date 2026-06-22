# libion_legacy API Documentation

## 1. System Implementation, Architecture & Behavior

### Component Overview
The API is implemented in `ion.c` and exposed via `include/ion/ion.h`. It consists of standard C functions that manage the lifecycle of memory allocated by the Linux kernel's ION driver. Because this library bridges the gap between older and newer kernel interfaces, the API provides functions that handle file-descriptor-based sharing and direct handle-based sharing.

### State & Lifecycle Management
The API requires the caller to manage the lifecycle of the `/dev/ion` device context as well as the allocated buffers.
- **Setup:** A client must call `ion_open()` to obtain a device file descriptor.
- **Resource Allocation:** Use `ion_alloc_fd()` (preferred for modern DMA-BUF paradigms) or `ion_alloc()` + `ion_share()` to allocate memory from a specific kernel heap.
- **Cleanup:** Free memory using `ion_free()` (if using handles) or `close()` (if using file descriptors). The session is finalized with `ion_close()`.

### Configurations
This API does not use or expose any system-level configurations (e.g., system properties or environment variables). All configuration parameters are passed during resource allocation:
- **`heap_mask`**: Determines the target memory heap for the allocation. Its impact depends on the kernel's supported heaps.
- **`flags`**: Controls operational impacts such as memory caching behavior.
- **`align`**: Defines the byte alignment requirement for the allocated memory.

## 2. Requirements Mapping

### Interface Requirements

#### Device Management
- **`int ion_open()`**: Opens `/dev/ion` and returns a file descriptor. Returns `< 0` on failure.
- **`int ion_close(int fd)`**: Closes the device file descriptor.

#### Memory Allocation & Freeing
- **`int ion_alloc_fd(int fd, size_t len, size_t align, unsigned int heap_mask, unsigned int flags, int* handle_fd)`**:
  - **Behavior:** Allocates memory and returns a file descriptor pointing to it (`handle_fd`).
  - **Fallback:** On legacy kernels, it simulates the modern behavior by calling `ion_alloc`, `ion_share`, and `ion_free` sequentially.
- **`int ion_alloc(int fd, size_t len, size_t align, unsigned int heap_mask, unsigned int flags, ion_user_handle_t* handle)`**:
  - **Behavior:** Allocates memory and returns a userspace handle. Only supported on legacy ION kernels.
- **`int ion_free(int fd, ion_user_handle_t handle)`**:
  - **Behavior:** Frees memory associated with an `ion_user_handle_t`.

#### Memory Mapping & Sharing
- **`int ion_map(int fd, ion_user_handle_t handle, size_t length, int prot, int flags, off_t offset, unsigned char** ptr, int* map_fd)`**:
  - **Behavior:** Maps an ION handle into the process's virtual memory address space using `mmap`. Only valid for legacy configurations.
- **`int ion_share(int fd, ion_user_handle_t handle, int* share_fd)`**:
  - **Behavior:** Converts an ION handle into a standard file descriptor (`share_fd`) which can be sent over IPC (e.g., Binder).
- **`int ion_import(int fd, int share_fd, ion_user_handle_t* handle)`**:
  - **Behavior:** Imports an ION file descriptor received via IPC and yields a local `ion_user_handle_t`.

#### Synchronization & Queries
- **`int ion_sync_fd(int fd, int handle_fd)`**: Synchronizes a shared file descriptor (CPU cache flush/invalidate).
- **`int ion_query_heap_cnt(int fd, int* cnt)`**: Queries the number of available ION heaps.
- **`int ion_query_get_heaps(int fd, int cnt, void* buffers)`**: Retrieves the available ION heaps into the provided buffer.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **API Freeze:** No new API methods should be introduced. The header `ion.h` must remain compatible with the historical `libion` implementation to guarantee source compatibility for the media codecs using it.
- **Error Propagation:** When updating or modifying IOCTL wrapper logic, ensure that negative `errno` values are faithfully returned. The caller relies on specific error codes (like `-EINVAL` or `-ENOTTY`) to make decisions.

### Regression Prevention
- **Legacy Fallbacks:** If touching `ion_alloc_fd()`, the fallback sequence (`alloc` -> `share` -> `free`) must remain atomically sound from the perspective of the kernel to avoid leaking memory handles.
- **Data Types:** `ion_user_handle_t` must remain an opaque type matching the kernel's expectation to prevent pointer truncation or type mismatch issues between 32-bit and 64-bit userspace environments.
