# Codec2 Hardware Synchronization & Fence Mechanics (`C2Fence`)

This document details the architectural design, synchronization pathways, and debugging procedures of the **Codec2 Fence Mechanism** (`C2Fence`) inside the Android platform.

---

## 1. Why Fences Instead of Thread Locks?

High-performance video codecs operate on independent hardware acceleration engines (SoC decoders/encoders) and memory pools (Gralloc, GPU, Display Compositor). Standard software synchronization blocks (such as Mutexes or Condition Variables) are highly inefficient here:
*   They force the CPU to block and wait for slow hardware stages, leading to context-switching overhead.
*   They cannot coordinate pipelines across isolated process boundaries (e.g. HAL drivers vs SurfaceFlinger display service vs App space) without expensive IPC round-trips.

Codec2 resolves this by using **Asynchronous Fences** (`C2Fence`):
*   Fences represent a promise of future data availability.
*   Instead of waiting for a hardware block to complete rendering, components submit queue transactions immediately accompanied by a wait fence. The downstream hardware engine stalls its internal queues at the hardware execution boundary until the fence is signaled—completely bypassing the CPU.

---

## 2. Sync FDs & Native Hardware Fences

In modern Android platforms, native hardware synchronization is driven by the **Linux Sync Framework** using **Sync File Descriptors** (Sync FDs):

```text
+---------------------+                      +---------------------+
|    App / Client     |                      |   C2 HAL Driver     |
+---------------------+                      +---------------------+
| Wrap Sync FD inside |                      | Wait for FD signal  |
| C2Fence wrapper     |                      | on hardware queue   |
+----------+----------+                      +----------+----------+
           |                                            ^
           |               Binder IPC                   |
           +----[ Transfers Sync FD over IPC safely ]---+
```

### A. Lifecycle of a Hardware Sync FD:
1.  **Creation:** When an allocator (like Gralloc) or a graphic producer dequeues a block, it generates a native sync fence file descriptor (Sync FD) representing the target hardware channel.
2.  **C2Fence Wrapping:** Codec2 wraps this native Sync FD inside a `C2Fence` object (specifically `_C2FenceFactory::CreateSyncFence(int fd)`).
3.  **IPC Marshalling:** When the work package (`C2Work`) is sent over Binder IPC, the Sync FD is marshaled safely across process boundaries:
    *   **In legacy `C2HIDL`:** The Sync FD is packed inside a legacy native handle structure (`native_handle_t`) and duplicated across process boundaries using legacy hwbinder utilities.
    *   **In stable `C2AIDL`:** The Sync FD is natively encapsulated inside a stable NDK file descriptor parcel (`ParcelFileDescriptor` / `ndk::ScopedFileDescriptor`), which duplicates the file descriptor key safely under standard stable NDK binder pipelines.
    *   The kernel duplicates the file descriptor, creating a matching wait gate in the target service process without leaking file descriptor keys.
4.  **Hardware Consumption:** The receiving driver registers the Sync FD directly into its hardware execution queue. The hardware pipeline stalls until the kernel signals that the physical pages are safe to parse.

---

## 3. The Surface Sync Fence Pathway (C2HIDL Only)

When rendering decoded output video frames onto Native Windows (Display Surfaces) under legacy **`C2HIDL`**, the queue pipeline coordinates buffer allocation gates using **Surface Sync Fences**:

<pre class="mermaid">
sequenceDiagram
    autonumber
    participant Pool as C2BufferQueueBlockPool
    participant SyncVar as C2SyncVariables (Shared Memory)
    participant Fence as Surface Sync Fence
    participant Compositor as SurfaceFlinger (Compositor)

    Pool->>SyncVar: Check isDequeueableLocked()
    Note over Pool,SyncVar: Surface Queue is Full! No slots available.
    SyncVar-->>Pool: returns false with waitId
    Pool->>Fence: Create Surface Fence with waitId reference
    Pool-->>Pool: Return C2_BLOCKING back to CCodec
    Note over Pool,Compositor: Decoder thread stalls on waitId fence
    Compositor->>Compositor: Renders pending frame and releases slot
    Compositor->>SyncVar: Update shared waitId variable and signal
    SyncVar->>Fence: Signals waitId
    Fence-->>Pool: Unblocks thread, completes dequeueBuffer() pipeline
</pre>

*   **Shared Memory Coordination:** The `C2BufferQueueBlockPool` and the surface queue driver share a small memory region mapping `C2SyncVariables`.
*   **Stall Prevention:** If a component calls `fetchGraphicBlock()` but all display buffers are currently held by the compositor (SurfaceFlinger), the pool registers a Surface Fence referencing a specific `waitId` and halts the queue feed thread.
*   **Signaling:** As soon as SurfaceFlinger presents a frame and releases a buffer slot back to the queue, the sync variable is updated, automatically signaling the `waitId` and unblocking the decoder pipeline.

> [!NOTE]
> **C2AIDL Alternative (Stable IPC Fences):**
> Modern **`C2AIDL`** (using `C2IgbaBlockPool`) completely bypasses this complex shared-memory `C2SyncVariables` and Surface Fence slot stall logic. It maps dynamic graphics blocks directly using NDK allocator pipelines, orchestrating standard stable IPC wait fences (`SharedFileDescriptor`) which are significantly less prone to deadlock conditions and kernel page contentions.

---

## 4. Troubleshooting Stuck Fences & Latency Starvations

A common platform integration bug is a "stuck fence" where the decoder pipeline freezes indefinitely or drop rates skyrocket because a sync gate is never signaled by the custom driver or compositor.

### A. Identifying Stuck Fences from Logs:
Filter logs for `CCodec` latency diagnostics or the `PipelineWatcher` timeline checks:
```text
W/PipelineWatcher: Pipeline has been full for 500ms (smoothness score drop)
W/CCodecBufferChannel: [c2.android.avc.decoder] queueInputBuffer: BlockPool is full; stalling feed pipeline
W/CCodec: [c2.android.avc.decoder] initiateReleaseIfStuck: Stopping state active for 550ms! Watchdog active.
```

### B. Steps to Diagnose Stuck Sync Gates:
1.  **Dumpsys Check:** Run `dumpsys media.codec` and search for the target active codec instance. Look for the `Queued Frames` and `Pending render count` metrics. If the pending render count matches your total display slot count (usually 4 to 8 slots), the display queue is blocked on a surface fence.
2.  **Kernel Sync FD Debugging:** Read the kernel's active sync drivers state:
    ```bash
    adb shell cat /sys/kernel/debug/sync/info
    ```
    This prints the active hardware fences list, showing their status (`active` vs `signaled`) and which specific driver module (GPU, display engine, or video processor) is currently holding the sync handle.
3.  **Trace Frame Present Timings:** Use Perfetto or standard Systrace to check the timing boundaries of `dequeueBuffer` blocks. If the GPU or Compositor threads are running slow, it will delay the Surface Fence releases, starving the decoder of free graphic blocks.
