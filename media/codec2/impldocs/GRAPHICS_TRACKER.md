# GraphicsTracker & Output Surface Flow Control (`GraphicsTracker`)

The **GraphicsTracker** (located in `frameworks/av/media/codec2/hal/client/GraphicsTracker.cpp` and `GraphicBufferAllocator.cpp`) manages output graphic buffer allocation backpressure, surface queue slot recycling, and display frame rate pacing for modern Codec2 client pipelines (specifically under **C2AIDL**).

---

## 1. Core Architectural Role

When decoders generate output frames, video frames must be rendered to Surface display windows (`IGraphicBufferProducer` or NDK Surface handles). If the application or window compositor (SurfaceFlinger) presents frames slower than the decoder produces them, graphic memory pages will bloat and exhaust the device's GPU page tables.

`GraphicsTracker` solves this by introducing a thread-safe, max-dequeue-bounded tracking gate:

*   **Max Dequeue Limit (`maxDequeueCount`)**: Sets the hard ceiling on the number of outstanding allocated output graphic blocks currently in transit.
*   **Slot Ownership Tracking**: Tracks each allocated `AHardwareBuffer` via `bufId` and fence handles across `allocate()`, `render()`, and `deallocate()` calls.
*   **Backpressure Gate**: Returns `C2_BLOCKING` when allocation capacity is saturated, forcing `CCodecBufferChannel` to stall input feeding until SurfaceFlinger presents a pending frame and releases a buffer slot.

---

## 2. Configuration & Surface Migration

When the application changes the rendering surface window (e.g. pivoting into fullscreen or changing display windows):

<pre class="mermaid">
sequenceDiagram
    autonumber
    participant CCodec as CCodecBufferChannel
    participant Tracker as GraphicsTracker
    participant Surface as Surface Window

    CCodec->>Tracker: configureGraphics(surface, generation)
    Tracker->>Tracker: Increment internal surface generation ID
    Note over Tracker: Migrate unrendered graphic blocks from old surface to new surface if possible
    Tracker->>Tracker: Set new surface pointer (or nullptr for direct allocation)
    CCodec->>Tracker: configureMaxDequeueCount(count)
    Tracker->>Tracker: Adjust available allocation tokens
</pre>

*   **Generation Tracking**: Every newly assigned surface increments a 32-bit generation counter. Allocation or render calls carrying stale generation IDs are automatically refused (`C2_REFUSED`), preventing race conditions where decoded frames are rendered to destroyed surfaces.
*   **Null Surface Fallback**: If configured with a null surface, `GraphicsTracker` shifts into direct allocation mode (fetching raw `AHardwareBuffer` handles via `GraphicBufferAllocator` without surface queue mapping).

---

## 3. Allocation & Lifecycle States

<pre class="mermaid">
graph TD
    AllocReq["allocate request"] -->|Check maxDequeueCount| CapacityCheck{"Slots Available?"}
    CapacityCheck -->|Yes| Fetch["GraphicBufferAllocator::allocate"]
    CapacityCheck -->|No| Block["Return C2_BLOCKING"]

    Fetch -->|Success| Active["Buffer Active: ID assigned"]
    Active -->|Application renders frame| Render["render: Render to Surface"]
    Active -->|Frame dropped / expired| Dealloc["deallocate: Recycle Slot"]

    Render -->|SurfaceFlinger releases buffer| Free["Slot Token Restored"]
    Dealloc --> Free
</pre>

1.  **Allocation (`allocate`)**: Checks current in-flight count against `maxDequeueCount`. If space exists, it requests an `AHardwareBuffer` and returns a wait fence. If full, it returns `C2_BLOCKING`.
2.  **Rendering (`render`)**: Binds an allocated `C2ConstGraphicBlock` to the surface queue slot using `SurfaceQueueBufferInput` parameters (timestamps, crop rects, transform flags).
3.  **Deallocation (`deallocate`)**: Called when a frame is dropped or released without rendering. It untracks the `bufId` and notifies the allocator gate, restoring slot capacity.

---

## 4. AIDL vs. Legacy HIDL Allocation Paths

| Feature | Legacy HIDL (`C2BufferQueueBlockPool`) | Modern AIDL (`GraphicsTracker` + `C2IgbaBlockPool`) |
| :--- | :--- | :--- |
| **Allocation Driver** | Legacy `IGraphicBufferProducer` binder slots | NDK `GraphicBufferAllocator` + `GraphicsTracker` |
| **IPC Transport** | `hwbinder` slot indices | NDK Binder + Stable Parcelables |
| **Sync Primitive** | Shared memory `C2SyncVariables` | Stable IPC Fence (`sp<Fence>`) |
| **Backpressure Gate** | `isDequeueableLocked()` waitId polling | Bounded `maxDequeueCount` token semaphore |
