# Component

## 1. System Implementation, Architecture & Behavior

- **Configurations:** This class does not manage any configuration parameters directly. It handles work queuing, buffer management, and asynchronous callbacks.

### Component & Class Overviews
The `Component` class serves as the HIDL HAL implementation wrapper for `IComponent`. It wraps an underlying `C2Component` and translates Treble HAL IPC calls into localized C2 API calls. It manages input/output surfaces, block pools, multi-access unit handling, and buffer lifecycle tracking via `InputBufferManager`.

### System Interactions
- **IComponent (HIDL):** Exposes methods to queue work, flush, drain, start, stop, and reset components across the HAL.
- **C2Component:** The actual Codec2 component performing processing.
- **IComponentListener:** A client-provided listener to receive callbacks for component completion or errors.
- **InputBufferManager:** Registers and unregisters frame data to track input buffer lifecycles and safely notify clients when memory is free.
- **ComponentStore:** Its parent store. Components report their birth and death to the store.
- **MultiAccessUnitHelper:** Assists in combining or splitting multi-access units when working with larger buffers (e.g., for batching in Large Audio Frames).
- **Component::Listener:** A subclass of `C2Component::Listener` that receives asynchronous callbacks from the core Codec2 framework (e.g., `onWorkDone_nb`, `onError_nb`) and forwards them to the client's `IComponentListener` via HIDL.
- **Component::Sink:** Implements `IInputSink` for components that accept input surfaces.

### Version Differences
- **1.0:** Base implementation tracking input buffers via `InputBufferManager` and translating `WorkBundle`s to `C2Work`s.
- **1.1:** Adds `MultiAccessUnitListener` an extended listener that handles gathering scattered work items when the component operates in multi-access unit (Large Audio Frame) mode.
- **1.2:** Handles Large Audio Frame (LAF) batching using `MultiAccessUnitHelper->scatter` to break large frames into smaller units for legacy components. Supports `setOutputSurfaceWithSyncObj`.

### Data Flow & Timing
Data processing is highly asynchronous. The following sequence diagram illustrates the typical data flow for queuing and completing work:

```mermaid
sequenceDiagram
    participant Client
    participant Component (HIDL)
    participant MultiAccessHelper
    participant C2Component (Core)
    participant Listener
    participant IComponentListener (Client)

    Client->>Component (HIDL): queue(WorkBundle)
    Component (HIDL)->>Component (HIDL): Register Input Buffers
    alt Multi-Access Unit enabled
        Component (HIDL)->>MultiAccessHelper: scatter(C2Works)
        MultiAccessHelper-->>Component (HIDL): scattered C2Works
    end
    Component (HIDL)->>C2Component (Core): queue_nb(C2Works)

    note over C2Component (Core): ... asynchronous processing ...

    C2Component (Core)->>Listener: onWorkDone_nb(C2WorkItems)
    alt Multi-Access Unit enabled
        Listener->>MultiAccessHelper: gather(C2WorkItems)
        MultiAccessHelper-->>Listener: gathered C2Works
    end
    Listener->>Listener: Unregister Input Buffers
    Listener->>Listener: Pack into WorkBundle
    Listener->>IComponentListener (Client): onWorkDone(WorkBundle)
```

### State & Lifecycle Management
- **Initialization:** Constructed with `C2Component`, listener, store, and buffer pool manager. Automatically registers a death recipient (`HwDeathRecipient`) on the client.
- **Block Pools:** Retains active `C2BlockPool` objects in `mBlockPools`. When a block pool is destroyed or the component resets/releases, block pools are properly disposed of. Safeguarded access via `mBlockPoolsMutex`.
- **Client Death (`onDeathReceived`):** If the client process unexpectedly dies, `Component` receives a callback via `HwDeathRecipient`. It immediately isolates and invalidates all active `C2BlockPool`s, notifying the `C2BqPoolInvalidator`, unregisters all in-flight buffers, and initiates a `release()` on the core component to free hardware resources.
- **Component States:** The client invokes state changes via `start()`, `stop()`, `reset()`, and `release()`. `Component` handles cleaning up deferred buffer queue blocks and clearing `mBlockPools` where appropriate. The destructor calls `reportComponentDeath()` on the `ComponentStore`.

## 2. Requirements Mapping

### System Requirements
- Seamlessly proxy data processing calls (queue, flush, drain) to the underlying codec implementation.
- Provide a highly robust bridge between IPC-bound media frameworks and locally running Codec2 instances. It must handle resource cleanup defensively in the event of unexpected client terminations.

### Component & Class Requirements
- **Work Translation**: Must accurately translate HIDL `WorkBundle` to and from native `C2Work` objects (using `objcpy`).
- **Buffer Tracking**: Must rigorously track incoming buffers through `InputBufferManager::registerFrameData` and unregister them when work is completed or flushed.
- **Asynchrony**: The `IComponent` interface methods (`queue`, `flush`, `drain`) map directly to the non-blocking (`_nb`) or state-machine (`_sm`) equivalents in the core `C2Component`.
- **Buffer Queue Configuration:** The component must handle mapping Codec2 GraphicBuffer interactions to standard Android `IGraphicBufferProducer` interfaces via `setOutputSurface` and the sync-object aware `setOutputSurfaceWithSyncObj`.

### Interface Requirements
- `start()`, `stop()`, `reset()`, and `release()` must propagate the state changes strictly down to the `C2Component`, ensuring any associated `MultiAccessUnitHelper` is also appropriately reset. Adhere strictly to the non-blocking semantics of `queue_nb`, `drain_nb`, and `flush_sm` specified by the Codec2 architecture.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Thread Safety**: The listener callbacks (`onWorkDone_nb`, `onError_nb`) execute on internal Codec2 threads. Any state modifications to `Component` triggered by these callbacks must be strictly thread-safe.
- **Listener Logic:** The `Component::Listener` class must remain non-blocking (`_nb`). Complex data structure conversions (like `beginTransferBufferQueueBlocks`) must avoid introducing unbounded latency, as they run on the Codec2 worker threads.
- **Multi-Access Units**: Be aware of the `MultiAccessUnitListener` wrapper. When introducing new types of payload or frame configurations, verify if they interfere with the `MultiAccessUnitHelper` logic (scatter/gather behavior).

### Regression Prevention
- **Memory Leaks:** The `InputBufferManager` maps IPC bounds to memory buffers. You MUST unconditionally balance `registerFrameData` with `InputBufferManager::unregisterFrameData` within the `queue`, `flush`, `onWorkDone_nb`, and teardown paths. Omitting this breaks IPC input buffer tracking and will cause immediate graphic and shared memory leaks.
- **Deadlocks:** The `mBlockPoolsMutex` and `mSinkMutex` protect specific resources. Ensure these locks are acquired and released locally. Never hold these locks while making a downstream IPC call (e.g., to the `IComponentListener`).
