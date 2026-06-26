# Codec Nodes Implementation Details

## Overview
The "Node" classes (`C2NodeImpl`, `C2AidlNode`, `C2OMXNode`) serve as compatibility layers that wrap a Codec 2.0 component (`Codec2Client::Component`) in an interface (`IOmxNode` or `IAidlNode`) required by Android's graphic buffer sources. They exist solely to facilitate `IGraphicBufferSource` configuration (e.g., when an encoder consumes input directly from a Camera or Screen surface), ensuring seamless hardware-accelerated video encoding pipelines.
## 1. System Implementation, Architecture & Behavior

### Configurations
*   **Timestamp Adjustments:** Supports configurations (via `setAdjustTimestampGapUs`) to enforce maximum or fixed timestamp gaps between frames.
*   **Usage Bits:** Configures GRALLOC consumer usage bits (`getConsumerUsageBits`, `setConsumerUsageBits`) based on the underlying C2 component's requirements so the buffer source allocates compatible graphics memory.
## System & Component Requirements
*   **System Requirements**: The system must provide stable GraphicBuffer flows from sources like Camera or Screen recording. Timing mechanisms and gralloc usage configurations must align with the target Codec 2.0 encoder.
*   **Component Requirements**: The Codec 2.0 component must process encoded `C2GraphicBlock` instances accurately and asynchronously yield back completion notifications so that buffers can be returned to the producer.
*   **Class Requirements**: `C2NodeImpl` (and its wrappers) must be completely non-blocking to the GraphicBufferSource. It is required to dispatch buffer processing to an internal asynchronous `QueueThread` and safely track outstanding buffers via `BuffersTracker`.
*   **Interface Requirements**: It must conform to `IOmxNode` or `IAidlNode` interfaces. Timestamp gaps must be corrected seamlessly, and it must manage the lifecycle of graphic buffers, responding asynchronously to `onInputBufferDone` and `onInputBufferEmptied`.

## System Interaction
*   **Buffer Sources:** Interacts primarily with `IOMXBufferSource` (legacy HIDL/Treble) and `IAidlBufferSource` (modern AIDL).
*   **Codec 2.0 Client:** Wraps `Codec2Client::Component` to translate buffer submissions from the buffer source into C2 hardware-compatible `C2GraphicBlock` objects.
*   **Surface / GraphicBuffer:** Maps incoming Android `GraphicBuffer` objects into C2-compatible allocations using `C2Allocator`.

## Data Flow & Timing
The Node acts as an active consumer. Because graphic buffer sources (like camera HALs) can produce frames at high speeds, `C2NodeImpl` decouples the source from the C2 component using a `QueueThread`.

### Graphic Buffer Submission Workflow
```mermaid
sequenceDiagram
    participant Source as GraphicBufferSource
    participant Node as C2NodeImpl
    participant Thread as QueueThread
    participant HAL as Codec 2.0 HAL

    Source->>Node: submitBuffer(GraphicBuffer)
    activate Node
    Node->>Node: Register in BuffersTracker
    Node->>Thread: Enqueue GraphicBuffer to thread
    deactivate Node

    Note over Thread: Asynchronous submission to prevent blocking Source

    activate Thread
    Thread->>Thread: Wrap in C2GraphicBlock
    Thread->>HAL: mComponent->queue(C2Work)
    deactivate Thread

    Note over HAL: Hardware encoding...

    HAL->>Node: onInputBufferDone / onInputBufferEmptied
    activate Node
    Node->>Node: Remove from BuffersTracker
    Node->>Source: return GraphicBuffer
    deactivate Node
```
`C2NodeImpl` encapsulates the heavy state management, keeping the outer wrapper classes thin.
*   **Buffer Tracking:** Uses a `BuffersTracker` (`mIdsInUse`, `mAvailableIds`) protected by a mutex to track which `GraphicBuffer` IDs have been handed down to the Codec 2.0 component and which have been returned.
*   **Dataspace & Formats:** Uses `Mutexed<android_dataspace>` and `Mutexed<uint32_t>` to safely track and update pixel format and color dataspace changes on the fly.
*   **Timestamp Workarounds:** Maintains states (`mFirstInputFrame`, `mPrevInputTimestamp`, `mPrevCodecTimestamp`, `mAdjustTimestampGapUs`) to perform timestamp adjustments and gap corrections required by older legacy components or specific encoding requirements.

## Life Cycle
*   **Initialization:** Constructed via `setInputSurface` or `setAidlInputSurface`. It spawns a dedicated `QueueThread` to prevent blocking the buffer source during buffer submission.
*   **Normal Operation (`submitBuffer`):**
    1. Receives a `GraphicBuffer` from the buffer source.
    2. Packages it into a `C2Work` item.
    3. Offloads the actual `queue` operation to the `QueueThread`.
*   **Tearing Down:**
    *   `freeNode()` stops the `QueueThread`, clears all tracked buffers, and signals the buffer source that it is disconnecting.
*   **Interfaces & API Utilization:**
    *   `submitBuffer()`: The primary entry point. The buffer source calls this to hand a frame to the encoder. The Node responds synchronously with `OK` if it accepts the buffer.
    *   `onInputBufferDone` and `onInputBufferEmptied` are callback interfaces. When the C2 component finishes reading a frame, it signals the node via these interfaces to return the `GraphicBuffer` to the source queue for reuse.
    *   *Error Protocol*: If `submitBuffer` fails (e.g., component is stopped), it returns an error and immediately un-tracks the buffer, forcing the buffer source to drop the frame.



## Guidelines for Safe Extension & Updates

### Extension & Modification
*   **Buffer Source Integration:** When integrating a new type of `IGraphicBufferProducer` or AIDL surface, encapsulate the translation logic inside a dedicated node wrapper (similar to `C2AidlNode`). Do not pollute the core `C2NodeImpl` with specific transport IPC logic.
*   **Queueing Enhancements:** Any modifications to how `C2GraphicBlock`s are instantiated must happen within the asynchronous `QueueThread`.

### Regression Prevention
*   **Buffer Leaks (`BuffersTracker`):** The single most critical invariant in this component is buffer tracking. Every `GraphicBuffer` received via `submitBuffer` MUST be returned to the source. If `onInputBufferDone` is bypassed or lost, the buffer source will permanently run out of buffers and stall the entire camera or rendering pipeline.
*   **Blocking Operations:** `submitBuffer()` must return immediately. Never execute blocking HAL commands directly from the caller's thread; always delegate them to the `QueueThread`.
