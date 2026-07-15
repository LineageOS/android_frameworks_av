# Low-Level Native Allocators & DMABUF System Heaps (`C2AllocatorDmaBuf`)

The **Low-Level Native Allocator Subsystem** (located in `frameworks/av/media/codec2/vndk/C2AllocatorDmaBuf.cpp`, `C2AllocatorIon.cpp`, `C2DmaBufUtils.cpp`, and `C2BufferUtils.cpp`) manages page allocations directly from Linux kernel memory heaps and memory management hardware.

---

## 1. Core Architectural Role

While `C2BlockPool` manages higher-level logical block caching and recycling, `C2Allocator` implementations interface directly with kernel drivers to allocate physical memory pages:

*   **`C2AllocatorDmaBuf`**: Modern Android memory allocator interfacing with Linux **DMABUF System Heaps** (`/dev/dma_heap/`).
*   **`C2AllocatorIon`**: Legacy Android memory allocator interfacing with the legacy Android ION driver (`/dev/ion`).
*   **`C2LinearAllocation` / `C2GraphicAllocation`**: Raw, low-level linear memory buffers and 2D graphic page map wrappers.

---

## 2. DMABUF System Heaps vs. Legacy ION

| Feature | Legacy ION Allocator (`C2AllocatorIon`) | Modern DMABUF Allocator (`C2AllocatorDmaBuf`) |
| :--- | :--- | :--- |
| **Kernel Device Node** | `/dev/ion` | `/dev/dma_heap/system`, `/dev/dma_heap/system-uncached` |
| **Allocation Mechanism** | Custom `ION_IOC_ALLOC` ioctl calls | Standard open on target DMABUF heap device |
| **Portability** | Android-specific custom driver | Standard Linux Upstream Kernel API |
| **Heap Selection** | Mask-based bitfields (e.g. `ION_HEAP_TYPE_SYSTEM`) | Path-based named heap devices |

---

## 3. Allocation & Memory Mapping Lifecycle

<pre class="mermaid">
sequenceDiagram
    autonumber
    participant Pool as C2BlockPool
    participant Alloc as C2AllocatorDmaBuf
    participant Kernel as Linux Kernel /dev/dma_heap
    participant MMAP as Process Address Space

    Pool->>Alloc: allocateLinearArray(capacity, usage)
    Alloc->>Kernel: open("/dev/dma_heap/system")
    Kernel-->>Alloc: Return DMABUF File Descriptor (fd)
    Alloc->>Alloc: Wrap fd inside C2DmaBufAllocation
    Alloc-->>Pool: Return C2LinearAllocation
    Pool->>MMAP: map(offset, size, prot, flags, &ptr)
    MMAP->>Kernel: mmap(fd, PROT_READ | PROT_WRITE, MAP_SHARED)
    Kernel-->>MMAP: Mapped virtual memory pointer (*ptr)
</pre>

---

## 4. CPU Cache Synchronization (`DMA_BUF_IOCTL_SYNC`)

When hardware accelerators (GPUs, DSPs, SoC hardware decoders) and CPU threads share physical DMABUF memory pages:

1.  **CPU Read/Write Access**: Before CPU reads or writes to a mapped `C2LinearAllocation` or `C2GraphicAllocation`, `C2DmaBufAllocation::map()` issues a sync call:
    ```cpp
    struct dma_buf_sync sync = { .flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW };
    ioctl(dma_buf_fd, DMA_BUF_IOCTL_SYNC, &sync);
    ```
2.  **Cache Invalidation**: Flushes dirty CPU L1/L2 cache lines to system DRAM so hardware engines read fresh data.
3.  **Completion Sync**: After CPU processing finishes, issuing `DMA_BUF_SYNC_END` ensures memory coherence before handoff back to hardware drivers.
