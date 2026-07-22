# Codec2 Android Implementation Documentation

Welcome to the Codec2 Android Implementation Developer Manual. This documentation set focuses on how Codec2 is integrated within the Android system-level media frameworks, detailing the Stagefright bridge, buffer management, synchronization fences, low-level component loading, HAL services, security sandboxing, low-level kernel memory allocators, and testing frameworks.

## 🏗️ Architecture & Core Components
*   **[Component Architecture](COMPONENTS.md)**: Overview of the Codec2 component lifecycle, core interfaces, state machines, and internal engines.
*   **[The Stagefright Bridge](STAGEFRIGHT_BRIDGE.md)**: Deep dive into `CCodec`, `Codec2Mapper`, `C2AidlNode`, and how Stagefright translates `MediaCodec` state loops to functional Codec2 routines.
*   **[Work Pipeline & Transactions](WORK_PIPELINE.md)**: Lifecycle of a work transaction (`C2Work`) from input queueing to output processing and error flag reporting.
*   **[Software Component SDK](SIMPLE_COMPONENT_SDK.md)**: Standardized framework (`SimpleC2Component`) for writing custom C2 software and hardware reference codecs.

## 💾 Memory, Low-Level Allocators & Flow Control
*   **[Block Pools & Allocation](BLOCKPOOLS.md)**: Understanding how linear and graphic memory block pools (`C2BlockPool`) interface with HAL allocators and window surfaces.
*   **[Low-Level DMABUF Allocators](LOW_LEVEL_ALLOCATORS.md)**: Kernel page page allocations (`C2AllocatorDmaBuf` / `C2AllocatorIon`), DMABUF heaps (`/dev/dma_heap/`), and CPU cache synchronization (`DMA_BUF_IOCTL_SYNC`).
*   **[Graphics Tracker & Flow Control](GRAPHICS_TRACKER.md)**: Managing output surface graphic buffer allocation backpressure, slot recycling, and display pacing (`GraphicsTracker`).
*   **[BufferPool HAL Mechanics](BUFFERPOOL_HAL.md)**: Inner workings of zero-copy shared memory IPC buffer pools and lockless Fast Message Queues (FMQ).
*   **[Multi-Access-Unit Processing](MULTI_ACCESS_UNIT.md)**: Performance optimization layer (`MultiAccessUnitHelper`) aggregating multiple small audio frames to minimize Binder IPC overhead.
*   **[Input Buffer Manager](INPUT_BUFFER_MANAGER.md)**: Thread-safe tracking and release policies preventing premature memory reclamation.
*   **[Fences & Synchronization](FENCES.md)**: Dynamic synchronization fences (`c2_fence_t`) protecting buffers in transit across IPC boundaries.

## ⚙️ Configuration, Plugins & HAL Services
*   **[Component Discovery & Store](COMPONENT_STORE.md)**: How the platform scans, loads, and queries codec plugins via `C2ComponentStore` and `StoreParameterCache`.
*   **[HAL Service Process & Security Sandbox](HAL_SERVICE_PROCESS.md)**: Architecture of `android.hardware.media.c2-service`, `StoreImpl` vendor registries, and Seccomp security policies.
*   **[HAL Filter Plugins](FILTER_PLUGINS.md)**: Extensible SDK (`FilterWrapper`) allowing injection of custom post-processing filters (HDR, scaling, tone mapping) into the HAL pipeline.
*   **[Parameters & Codec Vocabularies](PARAMETERS.md)**: Detail of the universal parameter type system (`C2Param`) and format/profile bindings.
*   **[Standard Configuration Indices](STANDARD_CONFIGS.md)**: Reference mappings for standardized Android configure variables (Bitrate Modes, Operating Rate, Low Latency, HDR metadata, SVC).

## 🛠️ Operations, Testing & Telemetry
*   **[Fault Injection & Testing Framework](FAULT_INJECTION_AND_TESTING.md)**: Failure simulation framework (`C2FaultInjection`) and coverage-guided security fuzzing targets (`fuzzer/`).
*   **[System Properties & Flags](SYSTEM_PROPERTIES.md)**: Configuration properties controlling HAL selection, CCodec behavior, and input surface overrides (`debug.stagefright.c2inputsurface`).
*   **[Debugging & Diagnostics](DEBUGGING.md)**: Practical guidelines for diagnosing crashes, driver deadlocks, memory leaks, and pipeline stalls.
