# BufferPool HAL (Zero-Copy IPC Memory Mechanics)

The **BufferPool** is an independent Android HAL module (located in `hardware/interfaces/media/bufferpool`) designed to manage cross-process memory allocations. Codec2 uses it extensively (via `C2PooledBlockPool`) to achieve Zero-Copy memory handoffs between the media framework and hardware drivers.

---

## 1. The Core Problem: Binder Limitations

Passing massive graphic or audio buffers (File Descriptors) between processes via standard Binder IPC for every single frame is prohibitively slow and exhausts kernel file descriptor tables.

**BufferPool's Solution**: Allocate memory into a centralized pool, keep the file descriptors open, and pass lightweight synchronization tokens (Connection IDs and Accessor handles) over IPC instead.

---

## 2. Architecture & The ClientManager

The system is orchestrated by a `ClientManager` singleton that runs in both the sending and receiving processes.

1.  **Connection (`ConnectionId`)**: When a codec starts, the `ClientManager` establishes a direct virtual connection between the client process (Stagefright) and the target process (HAL).
2.  **Allocation**: When Codec2 requests a buffer, the BufferPool backend allocates it (using Ashmem, DMABUF, or Graphic memory).
3.  **Token Sharing**: Codec2 packages a lightweight `BufferPoolData` token inside the `C2Work` payload.
4.  **Zero-Copy Mapping**: The receiving HAL passes the token to its local `ClientManager`. The manager instantly resolves the token into a physical memory pointer, bypassing any raw file descriptor copying overhead.

---

## 3. Fast Message Queues (FMQ)

To further eliminate Binder overhead, BufferPool relies on **FMQ (Fast Message Queue)**.
*   FMQ is a lock-free, shared-memory queue.
*   Instead of making a slow Binder call to notify the other process that a buffer has been recycled or invalidated, the `ClientManager` pushes status updates directly into the FMQ.
*   This allows the allocation and recycling synchronization loops to run at near-native memory speeds.

---

## 4. Interface Evolution: HIDL vs. AIDL

BufferPool has evolved alongside the platform's IPC standards:

*   **HIDL BufferPool V2.0 (`bufferpool`)**:
    *   **Backend**: Uses legacy `hwbinder` and HIDL-specific FMQ structures.
    *   **Usage**: Exclusively paired with **`C2HIDL`** Codec2 HALs.
    *   **Path**: `hardware/interfaces/media/bufferpool/2.0`

*   **Stable AIDL BufferPool (`bufferpool2`)**:
    *   **Backend**: Uses the modern stable NDK binder (`binder_ndk`) and the newer AIDL-compatible FMQ.
    *   **Usage**: Exclusively paired with **`C2AIDL`** Codec2 HALs.
    *   **Path**: `hardware/interfaces/media/bufferpool/aidl/default`
    *   **Benefit**: Standardizes memory sharing across the entire Android ecosystem using stable parcelable data types, improving security and reducing maintenance overhead compared to the legacy HIDL hardware bindings.

---

## 5. Active Buffer Invalidation (v2.0)

Improving upon earlier timeout-based cache eviction mechanisms, HIDL BufferPool V2.0 introduces active buffer invalidation (which is fully inherited by the modern AIDL `bufferpool2`).

Through the use of a `BufferInvalidationMessage`, the pool can proactively trigger cache invalidations to remote consumers over the shared FMQ the exact moment a buffer's reference usage drops to zero. This aggressively reclaims memory pages and eliminates the artificial memory bloat caused by waiting for static timeouts to expire.
