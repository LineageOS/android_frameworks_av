# Codec2 HAL Client

This directory (`frameworks/av/media/codec2/hal/client`) contains the C++ client libraries for the Codec2 Hardware Abstraction Layer (HAL). It serves as the primary interface for the Android media framework to communicate with Codec2 hardware and software components across process boundaries (via HIDL, AIDL, or APEX).

## 1. System Implementation, Architecture & Behavior

### System Interactions
The Codec2 HAL client bridges the gap between the Android Media Framework (like `MediaCodec` and `CCodec`) and the actual codec implementations (services).
- **Service Discovery & Connection:** The client dynamically connects to Codec2 component stores (e.g., software codecs, hardware vendor codecs) over HIDL or AIDL.
- **Data Flow:** The framework feeds raw or compressed media data (as `C2Work` objects) through the client to the underlying codec. The codec processes the data asynchronously and returns the results via a listener interface (`Codec2Client::Listener`).
- **Buffer Management:** The client integrates deeply with Android's graphics architecture (`BufferQueue`, `Surface`, `IGraphicBufferProducer`). It handles zero-copy buffer sharing between the codec and the display/render pipeline.

### Configurations
- The HAL client itself delegates most configurations (like `C2Param`) directly to the underlying HAL services.
- **Max Dequeue Count (`maxDequeueCount`)**: The primary configuration parameter managed across Graphic trackers (`GraphicsTracker`, `LegacyGraphicsTracker`, `OutputBufferQueue`). It restricts the maximum number of simultaneous allocations/dequeues, heavily impacting buffer flow, memory usage, and pipeline latency.

### Component & Class Overviews
- **`Codec2Client`:** The main entry point. Represents a connection to a `IComponentStore`. Manages the creation of components and interfaces.
- **`Codec2Client::Component`:** Represents an active codec instance (e.g., an H.264 decoder). Handles queuing work, flushing, starting, stopping, and buffer allocations.
- **`Codec2Client::Interface`:** Provides configuration and querying capabilities for a component without requiring the component to be fully active.
- **`GraphicBufferAllocator` / `GraphicsTracker`:** (AIDL) Manages the allocation and tracking of `AHardwareBuffer`s backed by a `BufferQueue`. They track outstanding allocations to recycle buffers efficiently.
- **`LegacyGraphicBufferAllocator` / `LegacyGraphicsTracker`:** Similar to the above, but tailored for older `IGraphicBufferProducer` interfaces.
- **`OutputBufferQueue`:** (HIDL) Manages `BufferQueue` and graphic blocks for HIDL-based components, ensuring consistent ownership during surface changes.

### Data Flow & Timing
Data is processed asynchronously. The framework queues work to the component, and the component returns completed work via the listener.

```mermaid
sequenceDiagram
    participant Framework
    participant Codec2Client_Component
    participant Codec2_Service
    participant OutputBufferQueue

    Framework->>Codec2Client_Component: queue(workItems)
    Codec2Client_Component->>Codec2_Service: queue(workItems)
    note right of Codec2_Service: Asynchronous Processing
    Codec2_Service->>Codec2Client_Component: onWorkDone(workItems) (via Listener)
    Codec2Client_Component->>OutputBufferQueue: holdBufferQueueBlocks()
    Codec2Client_Component->>Framework: onWorkDone(workItems)
    Framework->>Codec2Client_Component: queueToOutputSurface()
    Codec2Client_Component->>OutputBufferQueue: outputBuffer()
```

### State & Lifecycle Management
- **Initialization:** Created via `Codec2Client::CreateFromService()`. Components are instantiated via `createComponent()`.
- **Active Lifecycle:** A component goes through `start()`, `queue()`, `flush()`, and `stop()`.
- **Teardown:** `release()` is called to destroy the component and clean up resources. Graphic trackers clean up their internal cache and pipes when `stop()` or `onRequestStop()` is invoked.

## 2. Requirements Mapping

### System Requirements
- **Abstraction:** Must abstract the underlying IPC mechanism (HIDL vs AIDL vs APEX) so the framework uses a unified API.
- **Performance:** Must facilitate zero-copy buffer sharing and low-latency IPC for media processing.
- **Backward Compatibility:** Must support multiple HAL versions (V1.0, V1.1, V1.2) and legacy `BufferQueue` implementations.

### Component & Class Requirements
- **`Codec2Client`:** Must robustly handle service death (via `onDeath` listener) and fallback to available services.
- **`GraphicsTracker`:** Must strictly manage the maximum number of dequeued buffers (`mMaxDequeue`) to avoid stalling the render pipeline. It must properly synchronize concurrent allocate, render, and deallocate requests.

### Interface Requirements
- Errors must be gracefully propagated as `c2_status_t` values.
- `Listener` implementations must not block in `onWorkDone` or `onError` callbacks, as these are invoked from IPC threads.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding new IPC (e.g., a newer AIDL version):** Update `Codec2Client` to inherit or wrap the new interface. Ensure both the `Base` and `Configurable` interfaces are properly translated.
- **Graphic Buffer Handling:** When modifying `GraphicsTracker` or `GraphicBufferAllocator`, be extremely cautious with the `mLock` and `mConfigLock` mutexes. Lock ordering is strictly defined to prevent deadlocks.

### Regression Prevention
- **Invariants:**
  - The number of outstanding graphic buffers must never exceed `mMaxDequeue`.
  - The `Listener` must always be notified of work completion or errors; dropping work items silently will lead to framework freezes.
- **Testing:** Any changes to buffer management should be heavily tested with rotation and surface switching scenarios, as these are the most common sources of buffer leaks and lifecycle bugs.
