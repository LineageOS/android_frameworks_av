# Codec2 HAL Default Service

This directory contains the default Hardware Abstraction Layer (HAL) service for Codec2 (`android.hardware.media.c2-service`), which is responsible for discovering and instantiating hardware and software media codecs on an Android device.

## 1. System Implementation, Architecture & Behavior

### Configurations
The primary component store interface relies on the inner `StoreImpl::Interface` to define configurations for memory usage.

- **`ion-usage`** (`C2StoreIonUsageInfo`): Configures constraints for ION memory allocations.
  - **Impacts**: Enforces `CPU_READ` and `CPU_WRITE` usage flags. Defines `capacity` (in multiples of 1024 bytes), `heapMask`, `allocFlags`, and memory `minAlignment`.
  - **Dependencies**: Depends on vendor-specific mappings in `SetIonUsage()` to align with actual hardware gralloc/ION heaps.
- **`dmabuf-usage`** (`C2StoreDmaBufUsageInfo`): Configures constraints for DMA-BUF memory allocations.
  - **Impacts**: Enforces `CPU_READ` and `CPU_WRITE` usage flags. Defines `capacity` (in multiples of 1024 bytes), `allocFlags`, and sets `heapName` (defaults to `"system"`).
  - **Dependencies**: Depends on vendor implementations to update `SetDmaBufUsage()` with appropriate system-specific DMA-BUF heap names.

### Component & Class Overviews
The primary executable built from `vendor.cpp` provides the entry point for the Codec2 HAL service. It hosts the `IComponentStore` interface which allows media frameworks to query supported components, configuration parameters, and memory usage requirements.

- **`StoreImpl`**: The default implementation of `C2ComponentStore`. In this template, it serves as a stub or base configuration point. It returns `C2_NOT_FOUND` for components, expecting vendor implementations or other store modules to provide actual codec instances.
- **AIDL vs HIDL Support**: The service checks whether the AIDL interface is enabled (`::aidl::android::hardware::media::c2::utils::IsEnabled()`). If enabled, it initializes an AIDL-based `IComponentStore`; otherwise, it falls back to a HIDL-based `1.2::IComponentStore`.
- **Seccomp Minijail**: To restrict system calls and enhance security, the service is sandboxed using minijail (`android::SetUpMinijail`) with architecture-specific policies defined in `seccomp_policy/`.

### System Interactions
The C2 HAL service interacts with:
- **Media Framework**: The Android media framework binds to this service (via `AServiceManager_addService` or `registerAsService`) using the instance name `"default"`.
- **Memory Allocators**: The service configures metadata regarding memory usage (`ion-usage` and `dmabuf-usage`), establishing requirements for `CPU_READ` and `CPU_WRITE`.
- **Binder IPC**: Handles IPC requests via a binder thread pool (`ABinderProcess_startThreadPool` / `ProcessState::self()->startThreadPool()`).

### Data Flow & Timing
```mermaid
sequenceDiagram
    participant Init as Service Main
    participant Minijail as Minijail Policy
    participant Binder as Binder / Service Manager
    participant Store as StoreImpl (C2ComponentStore)
    participant Client as Media Framework

    Init->>Minijail: SetUpMinijail(base_policy, ext_policy)
    alt is AIDL enabled
        Init->>Init: runAidlService()
        Init->>Store: Create StoreImpl & AIDL ComponentStore wrapper
        Init->>Binder: AServiceManager_addService("default")
        Init->>Binder: ABinderProcess_joinThreadPool()
    else HIDL fallback
        Init->>Init: runHidlService()
        Init->>Store: Create StoreImpl & HIDL ComponentStore wrapper
        Init->>Binder: registerAsService("default")
        Init->>Binder: hardware::joinRpcThreadpool()
    end

    Client->>Binder: Request "default" IComponentStore
    Client->>Store: querySupportedParams / config
    Store-->>Client: Returns C2Param descriptors
```

### State & Lifecycle Management
- **Initialization**: The process starts by configuring the process state for VNDBINDER, launching a thread pool of size 8 (`kThreadCount`) to avoid blocking on IPC calls. Minijail is set up early to drop capabilities before entering the IPC loop.
- **Teardown**: The service is designed to run indefinitely in the background (`joinThreadPool` blocks forever). If it crashes or is killed, `init` will restart it based on its `.rc` configuration.

## 2. Requirements Mapping (System, Components, Classes, and Interfaces)

### System Requirements
- Must securely host codec component discovery in a sandboxed environment.
- Must support alternating binder and hwbinder calls, requiring at least 8 threads in the IPC pool.
- Must dynamically choose between AIDL and HIDL HAL implementations depending on the system configuration.

### Interface Requirements
- `IComponentStore` must be registered with the name `"default"`.
- The service must correctly apply memory usage profiles for both `C2StoreIonUsageInfo` and `C2StoreDmaBufUsageInfo`.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding Custom Codecs**: Vendors extending this code should modify `StoreImpl::createComponent` and `StoreImpl::listComponents` to instantiate their specific hardware codecs, rather than returning `C2_NOT_FOUND` / empty arrays.
- **Memory Allocator Usage**: To support custom gralloc/ION heaps, developers must update `SetIonUsage` and `SetDmaBufUsage` within `StoreImpl::Interface`.

### Regression Prevention
- **Seccomp Policy Updates**: Any new system calls introduced by new hardware drivers or codec libraries MUST be explicitly added to the architecture-specific `.policy` files in `seccomp_policy/` or the extended `android.hardware.media.c2-extended-seccomp_policy` file.
- **Thread Count**: Do not reduce `kThreadCount` below 8, as it will lead to deadlocks in stacked IPC sequences involving both Binder and HWBinder.
