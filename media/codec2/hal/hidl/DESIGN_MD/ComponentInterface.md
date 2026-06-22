# ComponentInterface

## 1. System Implementation, Architecture & Behavior

- **Configurations:** This class does not manage any configuration parameters directly. It delegates parameter querying and configuration for a specific `C2ComponentInterface` to the `Configurable` utility.

### Component & Class Overviews
The `ComponentInterface` class is the HAL implementation wrapper for `IComponentInterface`. It translates Treble boundaries for parameter querying and configuration for a specific `C2ComponentInterface`. It acts as a lightweight wrapper that delegates actual configuration and capability checks to the underlying C2 framework.

### System Interactions
- **IComponentInterface (HIDL):** Serves clients on the other side of the HAL.
- **C2ComponentInterface:** The underlying Codec2 component interface that holds the actual parameters and capabilities.
- **Configurable:** Wraps the interface into a `CachedConfigurable` instance, which provides the `IConfigurable` behavior for querying and setting parameters.
- **MultiAccessUnitInterface:** Optionally wraps large buffer interfaces for multi-access unit configurations (introduced in 1.1).

### Data Flow & Timing
```mermaid
sequenceDiagram
    participant Client
    participant ComponentInterface
    participant CachedConfigurable
    participant C2ComponentInterface

    Client->>ComponentInterface: getConfigurable()
    ComponentInterface-->>Client: IConfigurable (CachedConfigurable)

    Client->>CachedConfigurable: query/config()
    CachedConfigurable->>C2ComponentInterface: query/config()
    C2ComponentInterface-->>CachedConfigurable: results
    CachedConfigurable-->>Client: results
```

### State & Lifecycle Management
- **Initialization:** Created by the `ComponentStore` when requested. It instantiates a `CachedConfigurable` which caches supported parameter descriptors from the provided `ParameterCache`.
- **Stateless Nature:** Aside from the initialization of the configurable, `ComponentInterface` itself remains largely stateless, delegating most work to `CachedConfigurable`.

## 2. Requirements Mapping

### System Requirements
- Must provide clients with a robust way to inspect and configure codec parameters without instantiating the full codec processing component.
- Must cache supported parameters to reduce unnecessary IPC and framework crossings.

### Component & Class Requirements
- **Invariants:**
  - The `CachedConfigurable` must remain tightly coupled with the underlying `C2ComponentInterface`.
- **Behaviors:**
  - Safely handle optional `MultiAccessUnitInterface`.

### Interface Requirements
- `getConfigurable`: Must return the `IConfigurable` object which handles the extensive C2 parameter reflection and configuration logic.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **New Properties:** Adding new properties to the interface should generally be handled at the C2 parameter level. If HAL-specific interface methods are needed, add them to `IComponentInterface` and implement them here.
- **Initialization:** Ensure any new dependencies passed into `ComponentInterface` are correctly plumbed into the `CachedConfigurable` or the underlying `C2ComponentInterface`.

### Regression Prevention
- **Configurable Delegation:** Do not manually duplicate configuration logic in `ComponentInterface`; rely entirely on the established `CachedConfigurable` path to ensure consistency across the HAL.
