# Codec2 Android Implementation Documentation

Welcome to the Codec2 Android Implementation Developer Manual. This documentation set focuses on how Codec2 is integrated within the Android system-level media frameworks, detailing the Stagefright bridge, buffer management, synchronization fences, and low-level component loading.

## 🏗️ Architecture & Core Components
*   **[Component Architecture](COMPONENTS.md)**: Overview of the Codec2 component lifecycle, core interfaces, and internal state engines.
*   **[The Stagefright Bridge](STAGEFRIGHT_BRIDGE.md)**: Deep dive into `CCodec` and how it translates message-based `MediaCodec` state loops to functional Codec2 routines.
*   **[Work Pipeline & Transactions](WORK_PIPELINE.md)**: Lifecycle of a work transaction (`C2Work`) from input queueing to output processing.

## 💾 Memory & Buffer Management
*   **[Block Pools & Allocation](BLOCKPOOLS.md)**: Understanding how linear and graphic memory block pools (`C2BlockPool`) interface with HAL allocators and window surfaces.
*   **[BufferPool HAL Mechanics](BUFFERPOOL_HAL.md)**: Inner workings of zero-copy shared memory IPC buffer pools and Fast Message Queues (FMQ).
*   **[Input Buffer Manager](INPUT_BUFFER_MANAGER.md)**: Thread-safe tracking and release policies preventing premature memory reclamation.
*   **[Fences & Synchronization](FENCES.md)**: Dynamic synchronization fences (`c2_fence_t`) protecting buffers in transit across IPC boundaries.

## ⚙️ Configuration & Discovery
*   **[Component Discovery & Store](COMPONENT_STORE.md)**: How the platform scans, loads, and queries codec plugins via `C2ComponentStore`.
*   **[Parameters & Codec Vocabularies](PARAMETERS.md)**: Detail of the universal parameter type system (`C2Param`) and format/profile bindings.
*   **[Standard Configuration Indices](STANDARD_CONFIGS.md)**: Reference mappings for standardized Android configure variables.

## 🛠️ Operations & Telemetry
*   **[System Properties & Flags](SYSTEM_PROPERTIES.md)**: Configuration properties governing HAL selection, CCodec behavior, and input surface overrides (`debug.stagefright.c2inputsurface`).
*   **[Debugging & Diagnostics](DEBUGGING.md)**: Practical guidelines for diagnosing crashes, driver deadlocks, memory leaks, and pipeline stalls.
