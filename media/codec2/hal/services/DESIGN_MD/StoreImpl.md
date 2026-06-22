# StoreImpl Component

`StoreImpl` is a concrete implementation of the `C2ComponentStore` interface within the default Codec2 HAL service.

## 1. System Implementation, Architecture & Behavior

### Configurations
The `StoreImpl::Interface` sets up global parameters related to memory allocations.

- **`ion-usage`** (`C2StoreIonUsageInfo`): Configuration parameter for ION allocations.
  - **Impacts**: Dictates `CPU_READ` and `CPU_WRITE` capabilities, maximum capacity, `heapMask`, `allocFlags`, and `minAlignment` (defaulting to 0).
  - **Dependencies**: The actual values are populated via `SetIonUsage()`, which vendors must customize based on the device's gralloc usage logic.
- **`dmabuf-usage`** (`C2StoreDmaBufUsageInfo`): Configuration parameter for DMA-BUF allocations.
  - **Impacts**: Defines usage capabilities (`CPU_READ | CPU_WRITE`), capacity, `allocFlags` (defaulting to 0), and the target `heapName` (defaulting to `"system"`).
  - **Dependencies**: The `SetDmaBufUsage()` method applies these constraints and must be modified by vendors to target the correct underlying hardware DMA-BUF heap.

### Component & Class Overviews
- **`StoreImpl`**: Inherits from `C2ComponentStore`. In the context of `vendor.cpp`, it is largely a template/stub. It delegates parameter reflection to `C2ReflectorHelper` and parameter queries/configuration to an inner `Interface` class.
- **`StoreImpl::Interface`**: Inherits from `C2InterfaceHelper`. It registers configurable parameters for memory usage (`ion-usage` and `dmabuf-usage`), establishing default memory alignment and capability requirements for the system.

### Data Flow & Timing
When the media framework queries the HAL for supported parameters, the call is routed through `StoreImpl` to its internal `Interface`:
```mermaid
sequenceDiagram
    participant Client
    participant StoreImpl
    participant Interface

    Client->>StoreImpl: query_sm(stackParams, heapParamIndices)
    StoreImpl->>Interface: query(..., C2_MAY_BLOCK)
    Interface-->>StoreImpl: C2R (Result)
    StoreImpl-->>Client: c2_status_t
```

### State & Lifecycle Management
- **Initialization**: `StoreImpl` is instantiated once upon service startup. It initializes `mReflectorHelper` and `mInterface`.
- **Stateless Operation**: `StoreImpl` itself maintains no dynamic state regarding active codecs, as it returns `C2_NOT_FOUND` for codec creation.

## 2. Requirements Mapping

### Component & Class Requirements
- **Component Discovery**: `listComponents()` returns an empty list, and `createComponent()` returns `C2_NOT_FOUND`. This enforces the invariant that this default store provides NO codecs directly, serving only to publish global memory usage requirements.
- **Memory Parameter Defaults**:
  - ION Usage: Requires `CPU_READ | CPU_WRITE` with a default capacity in chunks of 1024 bytes.
  - DMA Buf Usage: Sets the default heap name to `"system"` with `allocFlags = 0`.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Vendor Customization**: Vendors cloning or modifying this class must implement the `createComponent()` logic. The `Vendor's TODO` comments highlight exactly where heap allocation logic needs to be overridden (`SetIonUsage` and `SetDmaBufUsage`).
- **Parameter Registration**: If the hardware store supports custom global C2 parameters, they must be registered in the `StoreImpl::Interface` constructor using the `DefineParam` builder pattern.

### Regression Prevention
- **Thread Safety**: Any state added to `StoreImpl` (such as caching component lists or maintaining active instances) must be heavily synchronized, as `IComponentStore` calls originate from a multi-threaded Binder pool (`kThreadCount = 8`).
