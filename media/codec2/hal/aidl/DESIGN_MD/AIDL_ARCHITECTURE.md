# Codec2 AIDL HAL Implementation Documentation

This directory contains the AIDL (Android Interface Definition Language) HAL (Hardware Abstraction Layer) implementation for Codec2. Codec2 is Android's primary flexible media codec framework.

## 1. System Implementation, Architecture & Behavior

### Configurations
- This directory contains the generic HAL components, which primarily act as passthrough wrappers. They do not define HAL-specific configurations and instead delegate configuration to the underlying Codec2 component implementations via the `Configurable` interface. (See InputSurface documents for surface-specific configurations).

### System Interactions
The Codec2 AIDL HAL serves as a bridge between the Android platform's media framework (e.g., MediaCodec) and the underlying hardware or software codec implementations (wrapped as `C2Component`s).

1. **Discovery and Creation**: The framework discovers capabilities and creates components via `ComponentStore`.
2. **Configuration**: Component parameters and supported values are queried and set through `Configurable`, which provides a generic parameter management interface (`IConfigurable`).
3. **Execution**: The core media processing happens via `Component`, which wraps `C2Component`. It manages state transitions, queues work bundles, and synchronizes data.
4. **Buffer Management**: `InputBufferManager` handles the tracking and release notifications of input buffers across IPC boundaries, optimizing for performance by batching notifications.
5. **Input Surface Integration**: When encoding from a Surface, the `inputsurface` subsystem (`InputSurface`, `InputSurfaceSource`) seamlessly links `ANativeWindow` frames into the codec's buffer pipeline.

### Component & Class Overviews
- **`ComponentStore`**: A singleton-like factory that lists, describes, and creates `Component` and `ComponentInterface` instances. It maintains a roster of active components and caches supported parameters for efficient querying.
- **`Component`**: Implements `IComponent`. Wraps the core `C2Component`. It maintains block pools, interfaces with `IComponentListener` for asynchronous callbacks, and handles state changes (start, stop, reset, release) and work queueing (`queue`, `flush`, `drain`).
- **`ComponentInterface`**: Implements `IComponentInterface`. Represents the configuration interface of a component without the heavy execution context.
- **`Configurable` / `CachedConfigurable`**: Implements `IConfigurable`. Provides a standardized way to read and write C2 parameters, complete with a caching mechanism to avoid redundant cross-process parameter validations.
- **`InputBufferManager`**: A singleton responsible for tracking the lifecycle of input buffers and issuing death notifications to remote listeners (clients) when buffers are no longer in use by the codec.

### Data Flow & Timing
Data is passed to the component via `WorkBundle`s. Each `WorkBundle` contains one or more `C2Work` objects encapsulating `C2FrameData`.

```mermaid
sequenceDiagram
    participant Client
    participant InputBufferManager
    participant Component
    participant C2Component

    Client->>Component: queue(WorkBundle)
    Component->>InputBufferManager: registerFrameData()
    Component->>C2Component: queue_nb(C2Work)

    Note over C2Component: Processing asynchronously

    C2Component-->>Component: onWorkDone(C2Work)
    Component->>InputBufferManager: unregisterFrameData()
    Component-->>Client: onWorkDone(WorkBundle)

    Note over InputBufferManager: Tracks buffer lifecycle
    InputBufferManager-->>Client: onInputBuffersReleased()
```

### State & Lifecycle Management
- **Initialization**: A component starts in the `UNINITIALIZED` state. Upon creation via `ComponentStore::createComponent`, it allocates its internal `C2Component` and `ComponentInterface`.
- **Execution**: `start()` moves the component to the `RUNNING` state. Block pools can be created to allocate output buffers.
- **Teardown**:
  - `stop()` halts processing and returns to the initialized state.
  - `reset()` completely resets the internal state and parameters.
  - `release()` frees up all hardware and software resources. The `ComponentStore` tracks component deaths to prevent resource leaks.

## 2. Requirements Mapping

### System Requirements
- **IPC Efficiency**: Must minimize Binder calls during active encoding/decoding. Achieved via batched notifications in `InputBufferManager` and cached parameter structures in `CachedConfigurable`.
- **Concurrency & Thread Safety**: Must safely handle multi-threaded access from Binder threads and internal processing threads. All classes utilize tight `std::mutex` locks to protect state transitions and roster updates.

### Component & Class Requirements
- **`Component`**: Must reliably propagate `C2Work` to the underlying `C2Component`, handling block pools strictly mapping client IDs to local `C2BlockPool` instances.
- **`ComponentStore`**: Must provide accurate descriptions of `C2StructDescriptor`s for all supported parameters without querying the C2 plugin redundantly.
- **`InputBufferManager`**: Must track buffer references accurately. If a buffer is destroyed, the notification to the client must occur within the configured `notificationIntervalNs`.

### Interface Requirements
- **Error Handling**: Standardized to `ndk::ScopedAStatus` wrapping `c2_status_t` values. All AIDL methods must return explicitly mapped status codes.
- **Configuration Contract**: `Configurable::config` must return detailed `C2SettingResult` failures if requested parameters are invalid, unsupported, or read-only.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding New Interfaces**: When adding a new AIDL interface implementation, ensure it accurately reflects the corresponding C2 interface. Inherit from `Bn...` classes and properly initialize memory.
- **Parameter Additions**: If modifying C2 parameters, ensure the `ParameterCache` in `ComponentStore` is updated. Do not bypass `Configurable` for parameter queries.
- **Input Surface Modifications**: Any changes to `inputsurface` must ensure `AImageReader` lifecycle events are strictly synchronized with codec states.

### Regression Prevention
- **Invariants**:
  - `ComponentStore` must never leak a `Component`. The roster must be updated on destruction.
  - `InputBufferManager` must never crash upon a buffer's death; weak pointers (`std::weak_ptr`) must be used for listeners.
- **Thread Safety**: Never hold a mutex while making outbound Binder calls (`listener->...`), as this will lead to deadlocks.
- **Lifecycle**: Ensure `release()` acts as an absolute teardown. No background threads should remain active after `release()` is invoked on a component.
