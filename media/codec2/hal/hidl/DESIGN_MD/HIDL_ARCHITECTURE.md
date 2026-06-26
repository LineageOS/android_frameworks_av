# Codec2 HAL HIDL Utilities

This directory (`frameworks/av/media/codec2/hal/hidl/DESIGN_MD`) contains the consolidated documentation for the utility classes that implement the Android HIDL Hardware Abstraction Layer (HAL) for Codec2 across versions 1.0, 1.1, and 1.2. These classes serve as the critical bridge between the Android framework's media subsystem (communicating via HIDL IPC) and the underlying Codec2 component implementations (`C2Component`, `C2ComponentStore`).

## 1. System Implementation, Architecture & Behavior

- **Configurations:** This module itself does not expose configurable parameters directly. It serves as a translation layer. Specific configuration parameters are queried and passed to the underlying C2 components via the `Configurable` utility.

### Component Overview
The implementation primarily consists of major components and lightweight wrappers:
1.  **[ComponentStore](ComponentStore.md)**: Implements `IComponentStore`. Acts as the central registry and factory for Codec2 components, managing their lifecycles and providing global configuration and metadata discovery.
2.  **[Component](Component.md)**: Implements `IComponent`. Wraps an individual `C2Component` to handle work queuing, buffer management, and asynchronous callbacks (via `IComponentListener`).
3.  **[ComponentInterface](ComponentInterface.md)**: The lightweight configuration proxy interface.
4.  **[Configurable](Configurable.md)**: Parameter reflection, querying, and updating logic.
5.  **[InputBufferManager](InputBufferManager.md)**: IPC-throttled death tracking for input buffers.
6.  **[Types](types.md)**: Data structure serialization and objcpy mappings.

### Version Differences
- **1.0:** Provides the base Treble HIDL HAL interfaces (`android.hardware.media.c2@1.0`). Introduces `Component`, `ComponentStore`, `Configurable`, `InputBufferManager`, and `types`.
- **1.1:** Reuses large portions of the 1.0 HAL. Introduces `MultiAccessUnitHelper` and `MultiAccessUnitInterface` to handle large audio frames (processing multiple access units in a single buffer). Wraps `C2Component` to manage dynamic capabilities.
- **1.2:** Inherits from previous versions, introducing support for a `FilterWrapper` plugin architecture. `createInterface` functions similarly but evaluates if the component needs a `MultiAccessUnitInterface` to handle large audio frame batching transparently.

### System Interactions

```mermaid
sequenceDiagram
    participant Client as Framework (Client)
    participant Store as ComponentStore
    participant Comp as Component
    participant C2Comp as C2Component
    participant Listener as ComponentListener (HIDL)

    Client->>Store: createComponent("c2.vpx.decoder")
    Store->>C2Comp: create()
    Store->>Comp: new Component(C2Component)
    Comp->>C2Comp: setListener(Component::Listener)
    Store-->>Client: returns sp<IComponent>

    Client->>Comp: queue(WorkBundle)
    Comp->>C2Comp: queue_nb(C2Work)
    C2Comp-->>Comp: Component::Listener::onWorkDone_nb(C2Work)
    Comp->>Listener: onWorkDone(WorkBundle)
```

## 2. Requirements Mapping

### System Requirements
- Implement the `android.hardware.media.c2` HAL strictly according to its HIDL definitions.
- Protect the internal Codec2 framework from potentially malformed parameters arriving over IPC.
- Minimize excessive IPC traffic (e.g., using bulk notifications in `InputBufferManager` and caching in `CachedConfigurable`).

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding HAL Methods:** Any new addition to the HIDL HAL requires careful mapping in the respective class wrapper. Update `types.h` to convert new structures.
- **Locking:** Classes here bridge multithreaded IPC with internal state. Do not execute blocking IPC callbacks or unknown client code while holding internal mutexes (e.g., `mStructDescriptorsMutex`, `mBlockPoolsMutex`, `mMutex`).
- **HIDL Versioning:** When adding new HIDL versions (e.g., 1.3), ensure that you inherit from the previous versions and only implement the new or modified methods (as seen with `createComponent_1_1` and `createComponent_1_2` in `ComponentStore`).

### Regression Prevention
- **Security:** Always treat HIDL blob structures as untrusted. When modifying `parseParamsBlob` or unpacking methods, rigorously test vector bounds checking to prevent buffer exploits.
- **Buffer Leaks:** Memory tracking relies on `InputBufferManager` reliably firing. Ensure all added `registerFrameData` calls have corresponding `unregisterFrameData` routines during teardowns, aborts, or flushes.
