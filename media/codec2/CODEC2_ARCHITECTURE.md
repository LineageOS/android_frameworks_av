# Codec2 Architecture & System Design Index

Welcome to the **Codec2** architecture documentation. Codec2 is Android's modern, hardware-accelerated media codec framework, bridging the gap between the high-level Android Media Framework (`MediaCodec`, `sfplugin`) and underlying hardware/software codec implementations across varying IPC versions (`AIDL`, `HIDL`).

This master index serves as the entry point to the comprehensive `DESIGN_MD` documentation suite spanning the entire Codec2 ecosystem. Each subsystem has its own dedicated architecture guide detailing system implementations, behavioral requirements, configurations, and extension guidelines.

## 1. System Integration & Framework Layer
These modules handle the direct translation and interaction between Android's standard media framework and the Codec 2.0 component model.

*   **[`sfplugin`](sfplugin/DESIGN_MD/SFPLUGIN_ARCHITECTURE.md)**: The core integration layer (Standard Framework Plugin). Maps `MediaCodec` and `MediaFormat` requests down into Codec 2.0 C++ API calls.
*   **[`sfplugin/utils`](sfplugin/DESIGN_MD/UTILS_ARCHITECTURE.md)**: Stateless mapping structures and utilities facilitating constant translation (e.g., color aspects, profile levels) between the framework and C2HAL.

## 2. Hardware Abstraction Layer (HAL)
The HAL directories provide the IPC mechanisms (AIDL and HIDL) enabling the Codec 2.0 framework to run in isolated vendor processes while servicing media requests from the system framework.

*   **[`hal/client`](hal/client/DESIGN_MD/CLIENT_ARCHITECTURE.md)**: The unified client-side interface used by the framework to discover and talk to remote codec components, transparently wrapping AIDL and HIDL transport layers.
*   **[`hal/common`](hal/common/DESIGN_MD/COMMON_ARCHITECTURE.md)**: Shared utility classes, memory management blocks, and buffer wrapping logic used across both IPC implementations.
*   **[`hal/aidl`](hal/aidl/DESIGN_MD/AIDL_ARCHITECTURE.md)**: The modern AIDL-based Codec 2.0 HAL implementation.
    *   **[`hal/aidl/inputsurface`](hal/aidl/DESIGN_MD/INPUTSURFACE_ARCHITECTURE.md)**: Manages graphic buffer sources and camera/screen inputs natively via AIDL.
*   **[`hal/hidl`](hal/hidl/DESIGN_MD/HIDL_ARCHITECTURE.md)**: The legacy HIDL-based Codec 2.0 HAL implementations (supports 1.0, 1.1, and 1.2).
*   **[`hal/services`](hal/services/DESIGN_MD/SERVICES_ARCHITECTURE.md)**: Entry points and initialization routines for launching the standalone vendor Codec 2.0 HAL processes.
    *   **[`hal/services/seccomp_policy`](hal/services/DESIGN_MD/SECCOMP_POLICY_ARCHITECTURE.md)**: Strict syscall whitelists enforcing security boundaries for codec sandboxes.

## 3. Core Components & Ecosystem
Modules providing base implementations, buffer management, backward compatibility, and testing structures.

*   **[`components`](components/DESIGN_MD/BASE_ARCHITECTURE.md)**: Base classes (e.g., `SimpleC2Component` inside `base/`) used by software codecs and hardware vendors to drastically simplify implementing standard Codec 2.0 interfaces.
*   **[`vndk`](vndk/DESIGN_MD/VNDK_ARCHITECTURE.md)**: Vendor NDK compatibility layer, providing standard `C2Buffer` management, allocators, and memory mapping logic for hardware vendors.
*   **[`libion_legacy`](libion_legacy/DESIGN_MD/LIBION_LEGACY_ARCHITECTURE.md)**: Wrappers maintaining compatibility for legacy ION memory allocators.
*   **[`faultinjection`](faultinjection/DESIGN_MD/FAULTINJECTION_ARCHITECTURE.md)**: Specialized modules for artificially inducing errors and testing the resilience of the codec pipelines.

---

*Note: All architecture documents follow a strict 3-part layout: (1) System Implementation, Architecture & Behavior (including Configurations), (2) Component & System Requirements, and (3) Guidelines for Safe Extension & Updates.*
