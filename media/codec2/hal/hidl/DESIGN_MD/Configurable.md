# Configurable

## 1. System Implementation, Architecture & Behavior

- **Configurations:** This class does not manage any configuration parameters directly. It implements the `IConfigurable` interface to expose Codec2 parameter querying and configuration capabilities across the Treble boundary.

### Component & Class Overviews
The `Configurable` utility abstracts and implements `IConfigurable` to expose Codec2 parameter querying and configuration capabilities across the Treble boundary. Codec2 objects of different types (ComponentStore, ComponentInterface) share the same HIDL interface `IConfigurable`.
`ConfigurableC2Intf` is an abstract interface that a C2 object implements. `CachedConfigurable` wraps a `ConfigurableC2Intf` to provide the HIDL implementation while caching supported parameter descriptors.

### System Interactions
- **HIDL Clients:** Interacts directly with Treble clients calling `query`, `config`, `querySupportedParams`, and `querySupportedValues`.
- **ComponentStore / ComponentInterface:** These components instantiate `CachedConfigurable` using their specific `ConfigurableC2Intf` implementations to expose configuration points.
- **ParameterCache:** Supplied by `ComponentStore`, it validates and caches `C2ParamDescriptor`s to reduce overhead during capabilities queries.

### Data Flow & Timing
```mermaid
sequenceDiagram
    participant Client
    participant CachedConfigurable
    participant ConfigurableC2Intf
    participant ParameterCache

    Note over CachedConfigurable, ParameterCache: Initialization
    CachedConfigurable->>ConfigurableC2Intf: querySupportedParams()
    ConfigurableC2Intf-->>CachedConfigurable: supported parameters
    CachedConfigurable->>ParameterCache: validate(supported parameters)

    Note over Client, CachedConfigurable: Runtime
    Client->>CachedConfigurable: config(inParams, mayBlock)
    CachedConfigurable->>ConfigurableC2Intf: config()
    ConfigurableC2Intf-->>CachedConfigurable: failures
    CachedConfigurable-->>Client: config results
```

### State & Lifecycle Management
- **Initialization:** During `init(cache)`, it eagerly queries supported parameters from the underlying `ConfigurableC2Intf` and caches them in `mSupportedParams` after validating them via `ParameterCache`.
- **Stateless Queries:** `query` and `config` are mostly stateless at the HAL layer, instantly deserializing the HIDL blob into `C2Param` pointers and proxying them down to the C2 framework.
- **Teardown:** Cleaned up automatically when its owning HAL object is destroyed.

## 2. Requirements Mapping

### System Requirements
- Enable clients to negotiate and configure codec settings dynamically without risking malformed parameter structures crashing the media server.
- Optimize IPC traffic by caching read-only supported parameter definitions.

### Component & Class Requirements
- **Invariants:**
  - `mSupportedParams` must strictly match the capabilities of the underlying C2 component.
  - Conversions between HAL HIDL structures (e.g., `hidl_vec<uint8_t>` blobs) and `C2Param` objects must be fully memory safe.
- **Behaviors:**
  - Safely parse parameter blobs utilizing `parseParamsBlob` and `updateParamsFromBlob` from `types.h`.

### Interface Requirements
- `query`: Must unpack requested parameter indices and return a packed blob of corresponding parameters.
- `config`: Must parse incoming parameter blobs, apply them, and report failures reliably.
- `querySupportedParams`: Must leverage `mSupportedParams` to fulfill requests efficiently over IPC.
- `querySupportedValues`: Must proxy valid field queries to the underlying framework and safely serialize the output ranges or values.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding new Configurable Types:** Implement `ConfigurableC2Intf` and wrap it in `CachedConfigurable`.
- **Parameter Parsing:** Modifications to parameter passing should be coordinated with `types.h` to ensure blob serialization remains backward compatible.

### Regression Prevention
- **Memory Safety:** When altering how parameters are mapped into blobs, strict bounds checking must be maintained to prevent out-of-bounds reads/writes from potentially malicious Treble clients.
- **Cache Invalidation:** If a codec's supported parameters ever change dynamically (highly uncommon), the caching mechanism in `CachedConfigurable` would need an update mechanism to prevent stale data.
