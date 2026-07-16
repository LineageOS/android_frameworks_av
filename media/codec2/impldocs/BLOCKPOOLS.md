# Codec2 Memory Allocation & BlockPool Architecture

This document details the architectural design and operations of the memory subsystems, allocation interfaces, and **Block Pools** (`C2BlockPool`) within the Android Codec2 (C2) framework.

---

## 1. Core Architectural Concept

To achieve high-speed frame distribution with **Zero-Copy** overhead, Codec2 decouples the physical memory allocation and recycling lifecycle from the functional media components:

*   **Allocators (`C2Allocator`)**: Concrete engines that perform the actual memory page allocations (e.g. Gralloc system heaps, ION flat maps, System Heap pages). They provide raw, flat memory wrappers (`C2LinearAllocation`, `C2GraphicAllocation`).
*   **Block Pools (`C2BlockPool`)**: High-level, state-managed caches that allot logical, target-bound segments called **Blocks** (`C2LinearBlock`, `C2GraphicBlock`) out of allocator storage. They manage buffer reuse, recycle returned components, and prevent expensive page allocation overhead during hot paths.

---

## 2. Standard BlockPool Types

Codec2 provides different BlockPool implementations tailored to specific pipeline requirements:

<pre class="mermaid">
graph TD
    Subclass[C2BlockPool Subclasses] -->|Local / Basic| Basic[Basic Pools: Local allocations]
    Subclass -->|Multi-Process / HAL IPC| Pooled[C2PooledBlockPool: HIDL / AIDL BufferPool]
    Subclass -->|Surface-Backed / Display| Surface[Surface-Backed Pools]

    Basic -->|Flat 1D| BasicLinear[C2BasicLinearBlockPool]
    Basic -->|Graphic 2D| BasicGraphic[C2BasicGraphicBlockPool]

    Surface -->|C2HIDL Only| BQ[C2BufferQueueBlockPool: Surface Producer Queue]
    Surface -->|C2AIDL Only| IGBA[C2IgbaBlockPool: Graphic Allocator Engine]
</pre>

### A. Basic Block Pools (Local Allocations)
*   **`C2BasicLinearBlockPool` / `C2BasicGraphicBlockPool`**: Simple local wrappers that fetch a new allocation from the backing raw allocator on every request. They are unoptimized and do not support recycling. Useful for initial frame parsing or static headers.

### B. C2PooledBlockPool (BufferPool HAL)
*   **Use Case:** Standard hardware-to-software and component-to-component pathways inside the system where memory handles pass across multiple process boundaries.
*   **Mechanism:** Adapts its backend driver automatically depending on the target HAL system:
    *   **`C2HIDL` (`VER_HIDL`):** Integrates with legacy `bufferpool` V2.0 client managers over hwbinder.
    *   **`C2AIDL` (`VER_AIDL2`):** Integrates with stable AIDL `bufferpool2` client managers over standard NDK binders.
    *   It caches memory allocations and passes reference tokens (Connection IDs and Accessor handles) over IPC, completely bypassing standard Binder handle copying.

### C. C2BufferQueueBlockPool (Native Surface Queue - C2HIDL Only)
*   **Use Case:** Decoders rendering video frames onto native window displays under legacy **`C2HIDL`** configurations.
*   **Mechanism:** Connects to the Surface Queue system (`IGraphicBufferProducer`). It maps client slots directly to physical memory allocations, synchronizing display frames through Producer/Consumer handshakes.

### D. C2IgbaBlockPool (Graphic Buffer Allocator - C2AIDL Only)
*   **Use Case:** Decoders rendering video frames onto native window displays under modern stable **`C2AIDL`** configurations.
*   **Mechanism:** Bypasses legacy slot index producers. It interfaces directly with the Stable AIDL **`IGraphicBufferAllocator`** (wrapped as `C2IgbaInterface`), allocating and managing graphic blocks natively via stable NDK interfaces.

---

## 3. The BufferPool HAL Pathway (`C2PooledBlockPool`)

The `C2PooledBlockPool` leverages a dedicated shared memory client manager to pass handles between isolated component processes:

<pre class="mermaid">
sequenceDiagram
    autonumber
    participant Client as CCodec / Client Process
    participant Pool as C2PooledBlockPool
    participant Manager as bufferpool::ClientManager
    participant HAL as C2 HAL Service Process

    Client->>Pool: fetchGraphicBlock(width, height, format, usage)
    Pool->>Manager: allocate(connectionId, params)
    Manager-->>Pool: returns native handle & BufferPoolData token
    Pool->>Pool: Wrap handle in C2GraphicBlock with token reference
    Pool-->>Client: returns C2GraphicBlock
    Client->>HAL: Send C2Work payload (carrying token reference) over Binder
    HAL->>Manager: receiveBuffer(token)
    Manager-->>HAL: Maps physical memory block instantly (Zero-Copy)
</pre>

1.  **Connection Registration:** At instantiation, the pool requests the `ClientManager` singleton (HIDL `bufferpool::ClientManager` or stable AIDL `bufferpool2::ClientManager` depending on target backend) to create a virtual connection pipeline, returning a unique `connectionId`.
2.  **Allocation Handoff:** When a component requests a block, the pool delegates to the manager. If a free block is cached in the pool, it is immediately returned. Otherwise, it instantiates a new allocator block and registers it.
3.  **Binder Token Sharing:** Instead of marshaling huge file descriptor arrays over Binder IPC, Codec2 packages a lightweight token (`BufferPoolData`).
    *   **In `C2HIDL`:** The token is sent over legacy hwbinder structures.
    *   **In `C2AIDL`:** The token is packed inside standard Stable AIDL Parcelable wrappers, ensuring type-safe marshalling.
    *   The receiving process passes this token back to its local ClientManager, mapping the underlying raw memory block instantly.

---

## 4. The Surface Queue Pathway (C2BufferQueueBlockPool - C2HIDL Only)

When rendering video streams to display surfaces in **`C2HIDL`**, the decoder must pull graphic buffers from the legacy Surface Queue dynamically. This is driven by `C2BufferQueueBlockPool` wrapping the `IGraphicBufferProducer` (IGBP):

<pre class="mermaid">
graph LR
    Sub[C2BufferQueueBlockPool] -->|IGBP dequeueBuffer| Dequeue[Dequeue slot from Surface Queue]
    Dequeue -->|Successful| Fetch[Fetch slot buffer and wrap in C2GraphicBlock]
    Dequeue -->|No Slots Available| Wait[Block thread & generate wait target C2Fence]
    Wait -->|Surface releases a slot| Signal[Unblock thread and complete block fetch]
</pre>

### A. Slot Mapping & Caching
The IGBP surface queue works with fixed **Slots** (usually 0 to 64 index limits). The pool maintains an internal caching structure:
*   At `dequeueBuffer()`, IGBP returns a slot index.
*   If the buffer needs reallocation (e.g. window size changes), the pool frees the older slot cache, allocates a new Gralloc buffer, and maps it to the target slot index.
*   Otherwise, it retrieves the cached `GraphicBuffer` handle, saving allocation cycles.

### B. Synchronization with C2SyncVariables
To prevent decoders from queueing frames when the user display is lagging (which would lead to buffer overflows), the pool coordinates allocations using **`C2SyncVariables`**:
*   `mSyncMem` is a small shared memory block containing synchronization integers shared between the client and HAL components.
*   Before calling `dequeueBuffer()`, the pool checks `syncVar->isDequeueableLocked(&waitId)`.
*   If the display queue is full, the pool blocks the allocating thread and creates a **Surface Fence** pointing to the `waitId`.
*   As soon as the display compositor (SurfaceFlinger) consumes a frame and frees up a slot, the sync variables are updated, signaling the fence and unblocking the decoder feed.

### C. Deferred Deallocation after Stop
To handle race conditions where the decoder is stopped but hardware blocks still reference legacy slots:
*   Calling `setDeferDeallocationAfterStop()` delays the clearing of raw `GraphicBuffer` slots.
*   The memory is safely preserved in cache until `clearDeferredBlocks()` is called (typically after the HAL stop step has finalized) or a subsequent `fetchGraphicBlock()` reallocates the slot, preventing access violations.

---

## 5. The Stable Graphic Allocator Pathway (C2IgbaBlockPool - C2AIDL Only)

In modern **`C2AIDL`** systems, the complex, producer-managed slot index handshakes are completely replaced by a native stable allocation model driven by **`C2IgbaBlockPool`**:

<pre class="mermaid">
graph TD
    Client[C2AIDL Client Process] -->|Passes Allocator Reference| Pool[C2IgbaBlockPool]
    Pool -->|Wraps NDK Allocator| IGBA[C2IgbaInterface: Stable Allocator]
    IGBA -->|Natively Allocates Graphic Blocks| GraphicBlock[C2GraphicBlock]
    GraphicBlock -->|Directly Shared via Stable IPC Fences| HAL[C2AIDL HAL Component]
</pre>

### A. NDK-Native Allocations (`C2IgbaInterface`)
*   Instead of interacting with binder-dependent producers (`IGraphicBufferProducer`), the pool wraps the stable NDK **`IGraphicBufferAllocator`** interface (abstracted inside the codebase as `C2IgbaInterface` to keep HAL dependencies clean).
*   It allocates and fetches graphic blocks natively via standardized NDK memory handles, completely avoiding legacy client slot indexes.

### B. Stable IPC Synchronization
*   Since allocation is native and type-safe under the stable NDK binder framework, `C2IgbaBlockPool` bypasses the need for the complex, shared-memory `C2SyncVariables` lock steps.
*   Synchronization boundaries are coordinated natively using standard stable IPC file descriptor fences (`SharedFileDescriptor`), which are much safer, less prone to process-deadlock vulnerabilities, and prevent page table contentions.

---

## 6. Advanced Block Model (Application Ownership)

Codec 2.0 empowers the application layer to allocate, configure, and maintain ownership of memory buffers. Ownership is transferred strictly to the Codec only during the active `queue()` processing window.

To support this advanced lifecycle, the framework categorizes buffers meticulously into application-facing structures:
*   **Linear Types**: `LinearBlockBuffer` and secure `EncryptedLinearBlockBuffer`.
*   **Graphic Types**: `GraphicBlockBuffer` and `GraphicMetadataBuffer`.

These structures guarantee that once processing is completed, the blocks are recycled and the ownership gracefully returns to the app, preventing rogue HAL drivers from holding onto native memory pages asynchronously.
