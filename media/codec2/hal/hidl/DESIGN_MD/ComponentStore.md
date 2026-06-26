# ComponentStore

## 1. System Implementation, Architecture & Behavior

- **Configurations:** This class does not manage any configuration parameters directly. It serves as a factory and registry.

### Component & Class Overviews
`ComponentStore` provides the HIDL HAL implementation for the `IComponentStore` interfaces (versions 1.0 through 1.2). It serves as the primary factory and registry for Codec2 components within the HAL service process. It wraps the core `C2ComponentStore`.

### System Interactions
- **HIDL Clients:** Interacts with Treble HAL clients over `IComponentStore`.
- **C2ComponentStore:** Proxies requests to the underlying local `C2ComponentStore` for creating C2 components and interfaces.
- **Component & ComponentInterface:** Acts as a factory to instantiate and return `Component` and `ComponentInterface` objects which wrap the underlying `C2Component` and `C2ComponentInterface`.
- **InputBufferManager:** Works indirectly with buffer pools when components are created.
- **Configurable:** Uses `CachedConfigurable` to expose its parameters (e.g., supported struct descriptors) to clients.

### Version Differences
- **1.0:** Base implementation tracking active components (`mComponentRoster`) and caching struct descriptors (`mStructDescriptors`).
- **1.1:** Introduces `StoreParameterCache` and `StoreIntf` to validate store parameters. Dynamically adds `MultiAccessUnitInterface` support and handles new `createComponent_1_1` methods.
- **1.2:** Handles `createComponent_1_2` method. Wraps created components with a `FilterWrapper` (for vendor-specific or platform filter plugins) and pre-loads `C2ParamReflector`s.

### Data Flow & Timing

```mermaid
sequenceDiagram
    participant Client
    participant ComponentStore
    participant C2ComponentStore
    participant Component

    Client->>ComponentStore: createComponent(name, listener, pool)
    ComponentStore->>C2ComponentStore: createComponent(name)
    C2ComponentStore-->>ComponentStore: C2Component
    ComponentStore->>ComponentStore: onInterfaceLoaded(intf)
    ComponentStore->>Component: new Component(C2Component, listener, pool)
    ComponentStore->>ComponentStore: reportComponentBirth()
    ComponentStore-->>Client: IComponent
```

### State & Lifecycle Management
- **Initialization:** Constructed with a `std::shared_ptr<C2ComponentStore>`. During initialization, it creates a `CachedConfigurable` to expose its own parameters and creates `mParameterCache`.
- **Component Roster:** Maintains a `mComponentRoster` (a map of `Component*` to `ComponentStatus` which tracks birth times). It uses `reportComponentBirth` and `reportComponentDeath` to track live components for debugging and dumpsys.
- **Interface Caching:** Bookkeeps loaded interfaces in `mLoadedInterfaces` and caches struct descriptors using `mStructDescriptors`. When a new component interface is loaded (`onInterfaceLoaded`), the cache of unsupported descriptors is cleared to allow re-querying.
- **Teardown:** When components are destroyed, they invoke `reportComponentDeath` to be removed from the roster.

## 2. Requirements Mapping

### System Requirements
- Must provide a robust, IPC-safe Treble boundary for querying and creating Codec2 components.
- Must ensure proper lifecycle tracking of spawned components to prevent resource leaks and aid in debugging.

### Component & Class Requirements
- **Creation Interfaces:** Must implement creation methods for all supported HIDL versions (1.0, 1.1, 1.2).
- **Parameter Reflection:** Uses `C2ParamReflector` (and dynamically adds the filter wrapper's reflector if present) to describe parameter indices into fully qualified structural descriptors.
- **Invariants:**
  - `mComponentRoster` must accurately reflect the set of currently active components.
  - Struct descriptors queried from the underlying `C2ComponentStore` must be successfully cached.

### Interface Requirements
- `createComponent`: Must instantiate a valid `IComponent` or return an error.
- `createInterface`: Must instantiate a valid `IComponentInterface`.
- `listComponents`: Must return a sequence of component traits corresponding to the underlying store.
- `getStructDescriptors`: Must safely look up and return `C2StructDescriptor`s for given indices.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Plugin/Filter Integration:** If extending component wrapping (like `FilterWrapper`), ensure the logic remains confined and correctly interacts with `mParamReflectors` so that custom parameters introduced by filters are accurately described to clients.
- **Multi-Access Unit:** The logic inside `tryCreateMultiAccessUnitInterface` is highly specific to the audio domain (`DOMAIN_AUDIO`) and the `API_SAME_INPUT_BUFFER` capability. Do not modify this capability check without fully understanding the impact on Large Audio Frame (LAF) feature deployments.
- **Caching:** When extending parameters or struct descriptors, ensure `mStructDescriptorsMutex` is held to prevent race conditions during cache population.

### Regression Prevention
- **Lifecycle tracking:** Do not bypass `reportComponentBirth` or `reportComponentDeath`. Modifying the `Component` destructor must carefully ensure `reportComponentDeath` is still called. Failing to do so will leave dangling pointers in `mComponentRoster`, leading to crashes during a dumpsys request.
- **Thread Safety:** `mStructDescriptorsMutex` and `mComponentRosterMutex` must always be held when accessing their respective structures, as client requests can arrive concurrently from multiple HIDL threads.
- **Bookkeeping:** Never bypass `onInterfaceLoaded`. If a new interface is loaded, the store must invalidate the `mUnsupportedStructDescriptors` cache because the new interface might have introduced previously unsupported structural definitions.
