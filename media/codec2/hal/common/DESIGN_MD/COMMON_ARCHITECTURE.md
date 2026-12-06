# Codec2 HAL Common Component

This directory (`frameworks/av/media/codec2/hal/common`) contains shared utility classes, structures, and helper components used in the Hardware Abstraction Layer (HAL) for Android's Codec2 framework. It provides foundational building blocks to manage data buffers, handle HAL interface selection (HIDL vs. AIDL), and manage complex buffering mechanisms like multi-access unit (Large Frame) processing.

## 1. System Implementation, Architecture & Behavior

### Configurations
- **HalSelection:** Relies on the `ro.vendor.api_level` system property and the `com.android.media.codec.flags.aidl_hal` feature flag to decide between AIDL and HIDL HAL interfaces. Debug overrides include the `media.c2.hal.selection` and `debug.stagefright.c2inputsurface` system properties.
- **MultiAccessUnitHelper:** Driven by the `C2_PARAMKEY_OUTPUT_LARGE_FRAME` parameter (`maxSize` and `thresholdSize`) to configure the scatter/gather buffering limits.
- **BufferTypes:** This component has no independent configurations; it acts purely as a translation layer.

### System Interactions
The files in this directory bridge the Android multimedia framework (e.g., MediaCodec) and the underlying Codec2 component implementations.
- **Buffer Management:** Facilitates the conversion, marshaling, and unmarshaling of buffers and work items across the IPC boundary (framework to HAL).
- **HAL Selection:** Checks system properties to determine whether to use HIDL or AIDL for the C2 HAL interfaces, enabling backward compatibility and smooth migration to AIDL.
- **Large Frame Processing:** Intercepts large buffers containing multiple access units (video/audio frames) and splits them before passing them to the actual codec, and vice-versa (gathering multiple output frames into a single large buffer) to reduce IPC overhead.

### Component & Class Overviews
- **BufferTypes (`BufferTypes.h`, `BufferTypes.cpp`)**: Contains templates and helper functions (primarily `objcpy`) to copy and transform between C2 framework structures (like `C2Work`, `C2Buffer`, `C2FrameData`) and their corresponding IPC/HAL equivalents. Also interfaces with `BufferPoolSender` to manage shared memory and block pools.
- **HalSelection (`HalSelection.h`, `HalSelection.cpp`)**: Contains utility functions to determine the HAL version (AIDL or HIDL) being used based on system properties and Android vendor API levels.
- **MultiAccessUnitHelper (`MultiAccessUnitHelper.h`, `MultiAccessUnitHelper.cpp`)**: Enables "Large Frame" features. It scatters a large input buffer into multiple `C2Work` units for the codec and gathers the individual output `C2Work` units back into large multi-access-unit buffers.

### Data Flow & Timing
Data flows from the client process into the HAL process. `BufferTypes` handles the marshaling of `C2Work` parameters. If Large Frame processing is enabled, `MultiAccessUnitHelper` intercepts the `C2Work` before it hits the actual component.

```mermaid
sequenceDiagram
    participant Framework as Framework / Client
    participant HAL as Codec2 HAL
    participant BufferTypes as BufferTypes (objcpy)
    participant MAU as MultiAccessUnitHelper
    participant Component as C2 Component

    Framework->>HAL: Queue C2Work (Large Buffer)
    HAL->>BufferTypes: Marshal/Unmarshal Work
    BufferTypes-->>HAL: Parsed C2Work
    HAL->>MAU: scatter()
    Note over MAU: Splits Large Buffer into multiple C2Work units
    MAU->>Component: queue(C2Work [1..N])

    Component->>MAU: onWorkDone(C2Work [1..N])
    MAU->>MAU: gather()
    Note over MAU: Merges multiple C2Work units into Large Buffer
    MAU->>HAL: onWorkDone(Large C2Work)
    HAL->>BufferTypes: Marshal back to Client
    BufferTypes-->>Framework: Return Work
```

### State & Lifecycle Management
- **Initialization:** Helper classes are typically instantiated when a C2 component is created within the HAL. `MultiAccessUnitHelper` allocates internal linear pools during construction if Large Frame support is enabled.
- **State Maintenance:** `MultiAccessUnitHelper` maintains state (like `mFrameHolder` and frame index mappings) to keep track of scattered frames and accurately reconstruct the gathered output frame.
- **Teardown:** On destruction or flush, helpers reset internal caches, clear active frame tracking, and release memory views.

## 2. Requirements Mapping

### System Requirements
- Must provide robust IPC translation for all core C2 data types.
- Must reduce IPC calls and overhead for high-framerate/high-bitrate streams by supporting Multi-Access Unit buffering.
- Must gracefully fallback to older HAL interfaces (HIDL) if AIDL is not supported on the target device.

### Component & Class Requirements
- **BufferTypes:** Must guarantee memory safety when copying FDs, Fences, and Graphic/Linear blocks. It must not duplicate ownership incorrectly.
- **MultiAccessUnitHelper:** Must strictly respect the components' `C2StreamMaxBufferSizeInfo` and tuning configurations (`maxSize`, `thresholdSize`). Must accurately track frame timestamps and ordinals across the scatter/gather boundary.

### Interface Requirements
- `BufferPoolSender::send()` must correctly map block pool IDs and handle transactions without memory leaks.
- Extensions to C2 parameters (in `ParamTypes.h`) must correctly map C2Param types to the HAL structure and vice-versa, ensuring correct size alignment (64-bit alignment rule).

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding New HAL Types:** When updating the HAL interface (e.g., a new AIDL version), corresponding `objcpy` functions must be added to `BufferTypes.h` to translate the new types.
- **Adding New Large Frame Features:** Modifications to `MultiAccessUnitHelper` should carefully manage the `mLock` mutex. State changes in `scatter` and `gather` are highly concurrent.
- **Parameter Alignment:** When working with `ParamTypes.h`, remember that all `C2Param` structures must be 64-bit aligned. Use the provided macros/helpers.

### Regression Prevention
- **Avoid Memory Leaks:** Fences (`C2Fence`) and Native Handles (`native_handle_t`) managed by `BufferTypes` must have their ownership clearly defined. Do not close original handles before transactions complete.
- **MultiAccessUnit Integrity:** Any change to frame indexes or ordinals must ensure that the `gather` step can correctly identify and merge the corresponding output frames. Missing or corrupted frame IDs will lead to stalls or dropped frames.
- **Concurrency:** Ensure Thread-Safety in `MultiAccessUnitHelper`. The `scatter`, `gather`, `flush`, and `error` methods can be called concurrently by different framework threads.
