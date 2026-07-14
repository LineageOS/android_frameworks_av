# HAL Input Buffer Tracking & Memory Safety (`InputBufferManager`)

This document details the architectural design, synchronization models, IPC optimizations, and resource diagnostics of the **Input Buffer Manager** (`InputBufferManager`) within the Android Codec2 (C2) HAL utility layers.

---

## 1. The Core Problem: Multi-Process Memory Safety

In standard multi-process Android pipelines, CCodec (client process) shares input graphic and linear frame payloads with the hardware driver (isolated HAL service process) over Binder IPC:

```text
+-----------------------+                    +-----------------------+
|  CCodec (App Process) |                    | C2 HAL Driver Process |
+-----------------------+                    +-----------------------+
| Owns C2Buffer handle  +--[ IPC Handoff ]-->| Parses & locks frame  |
|                       |<--[ Release Call ]-+ page mappings         |
+-----------------------+                    +-----------------------+
```

When an input frame is queued:
1.  CCodec sends a work transaction containing input buffers to the driver. The driver maps the raw graphic/memory pages to parse them.
2.  Once the driver has completed reading the input buffers (which often happens *before* the actual encoding/decoding work is fully finalized), it must release its reference handles.
3.  If the driver delays releasing these references, the memory pages remain locked in system memory. This quickly leads to **Buffer Pool Starvation** or **System Out of Memory (OOM)** failures.
4.  If the HAL driver process crashes, CCodec must immediately untrack and release all shared frame buffers to prevent severe system-wide Binder memory leakages.

The **`InputBufferManager`** is a specialized thread-safe utility class designed to solve this synchronization problem.

---

## 2. Structural Record Model & Lifecycle

The `InputBufferManager` is implemented as two separate, independent target singletons inside AOSP to support the parallel HAL branches:
*   **`C2HIDL InputBufferManager` (`hal/hidl/1.X/utils/InputBufferManager.cpp`)**: Tracks legacy HIDL listener interface callbacks (`android::hardware::media::c2::V1_X::IComponentListener`).
*   **`C2AIDL InputBufferManager` (`hal/aidl/InputBufferManager.cpp`)**: Tracks modern Stable AIDL listener interface callbacks (`aidl::android::hardware::media::c2::IComponentListener`).

Both singletons maintain independent internal collections of active input buffer records:

### A. The Tracked Record Triple:
Each tracked buffer registration is stored as a specific data record:
$$\text{Record} = (\text{Listener}, \text{FrameIndex}, \text{BufferIndex})$$

*   **Listener (`IComponentListener`)**: The hwbinder (`C2HIDL`) or stable NDK binder (`C2AIDL`) callback channel used to notify the client process when a buffer is safely released.
*   **FrameIndex**: The sequence identifier of the input work item (`C2WorkOrdinal::frameIndex`).
*   **BufferIndex**: The slot index of the buffer within the work let array payload.

### B. Lifecycle Operations:

<pre class="mermaid">
sequenceDiagram
    autonumber
    participant Client as CCodec / Client Process
    participant IBM as InputBufferManager (HAL Utility)
    participant Driver as C2 HAL Component Driver

    Client->>Driver: queue(C2Work payload)
    Driver->>IBM: registerFrameData(listener, inputC2FrameData)
    Note over IBM: Adds frame triples to tracking maps & registers death monitors
    Driver->>Driver: Processes input buffer pages...
    Driver->>IBM: unregisterFrameData(listener, inputC2FrameData) [On Work Done / Flush]
    Note over IBM: Untracks triples and triggers IComponentListener::onInputBuffersReleased()
    IBM-->>Client: Returns buffer slot ownership back to client process
</pre>

1.  **Registration (`registerFrameData`):** During the `queue()` transaction, the HAL driver wrapper calls `registerFrameData()`. This inserts triples for all non-null input buffers in the work package into tracking maps and registers reference death monitors.
2.  **Untracking (`unregisterFrameData`):** When the driver finishes reading the input pages (or when a pipeline `flush()`, `reset()`, or component shutdown occurs), it calls `unregisterFrameData()`. This instantly removes the tracked triples and fires release notifications.

---

## 3. IPC Callback Optimization

Since buffer release notifications require Binder IPC transactions, notifying the client for *every single* input block release would overwhelm the Binder IPC system, causing significant processing latency and frame drops.

To solve this, `InputBufferManager` groups and batches notifications:

> [!TIP]
> **C2AIDL Stable Binder IPC Benefits:**
> In **`C2AIDL`**, the stable NDK binder backend (`binder_ndk`) leverages standard, system-wide thread pools instead of the hardware-specific, isolated `hwbinder` loops of **`C2HIDL`**. This improves multi-threaded callback latency, avoids system priority inversions, and lowers CPU overhead during high-frequency callback intervals.

*   **Notification Interval (`mNotificationIntervalNs`):** Any two subsequent release callback IPC calls to the same client listener are forced to be at least **1ms** apart (default `kDefaultNotificationIntervalNs = 1,000,000ns`).
*   **Release Cache Buffering:** When buffers are released, the manager inserts them into a local thread-safe queue. The background thread batches all cached release markers and sends them in a single, combined Binder call (`IComponentListener::onInputBuffersReleased()`) when the notification interval window opens, saving thousands of Binder transactions per second.

---

## 4. Diagnostic Playbook: Debugging Buffer Stalls & Memory Leaks

If a custom vendor driver fails to coordinate correctly with the `InputBufferManager` (or leaks listeners references during resets), you will observe severe pipeline starvations or memory crashes.

### A. Diagnosing Buffer Leakage Indicators:
*   The memory footprint of the media extractor process or the HAL driver process climbs steadily during video playback.
*   Logcat reports pipeline starvations and Gralloc allocation failures:
```text
E/C2BlockPool: Failed to fetch graphic block: C2_NO_MEMORY (-ENOMEM)
W/PipelineWatcher: Pipeline has been full for 1200ms (starvation detected)
```

### B. Troubleshooting Stalled Releases:
1.  **Check Registration Audits:** Enable debug properties to track all active `InputBufferManager` transactions:
    ```bash
    adb shell setprop log.tag.InputBufferManager DEBUG
    ```
    Search the log files for registration vs unregistration balances:
    ```text
    D/InputBufferManager: registerFrameData: tracking frame 10253, buffers count: 2
    D/InputBufferManager: unregisterFrameData: releasing frame 10253, buffers count: 2
    ```
    If you see registrations but never see the corresponding unregistrations for old frame indices, the custom driver is locking input pages internally and failing to execute proper return hooks!
2.  **Verify Reset/Stop Handshakes:** When CCodec stops or resets, the driver must call `unregisterFrameData(listener)` to clear *all* remaining references. If the driver fails to call this during teardowns, the old frames remain permanently locked in memory. Verify that the driver's standard `reset()` and `release()` routines execute this cleanup step.
3.  **Validate IPC Batching Intervals:** If you observe high binder latency or CPU overhead during playback, check if the notification interval was set to an excessively low number (e.g. 0ns). Verify that the default 1ms interval is preserved to maintain safe batching bounds.
