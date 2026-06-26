# Types (types.h)

## 1. System Implementation, Architecture & Behavior

- **Configurations:** This class does not manage any configuration parameters directly. It provides types mapping utilities.

### Component & Class Overviews
The `types.h` and `types.cpp` files constitute a fundamental utility module for the Codec2 HIDL HAL. They define mapping functions to seamlessly convert objects, structures, and status codes back and forth between the C++ Codec2 framework representations (`C2Param`, `C2Work`, `C2Status`) and the generated HIDL HAL types (`ParamDescriptor`, `WorkBundle`, `Status`).

### System Interactions
- **All HAL components (`Component`, `ComponentStore`, `Configurable`):** Extensively use these mapping functions to bridge the incoming IPC data structures into native C2 framework structures and vice versa.
- **BufferPoolManager:** Defines abstractions like `BufferPoolSender` and `DefaultBufferPoolSender` to facilitate connecting the buffer pool IPC mechanisms across process boundaries.

### Data Flow & Timing
Data conversion is predominantly stateless and synchronous:
```mermaid
sequenceDiagram
    participant Client
    participant HAL_Component
    participant TypesUtils
    participant C2Framework

    Client->>HAL_Component: HIDL call (e.g. WorkBundle)
    HAL_Component->>TypesUtils: objcpy(WorkBundle -> C2Work)
    TypesUtils-->>HAL_Component: List of C2Work
    HAL_Component->>C2Framework: c2_component->queue(C2Work)
    C2Framework-->>HAL_Component: c2_status_t
    HAL_Component->>TypesUtils: c2_status_t -> Status
    TypesUtils-->>HAL_Component: Status
    HAL_Component-->>Client: Return Status
```

### State & Lifecycle Management
- **Conversion Methods:** The `objcpy()` function overloads are inherently stateless.
- **Buffer Pool Sender:** `DefaultBufferPoolSender` holds a connection state and manages an internal mutex to ensure that buffer pool IPC connection setups (`setReceiver`, `send`) are thread-safe and refresh automatically.
- **Parameter Blobs:** Parameter parsers (`parseParamsBlob`, `createParamsBlob`) strictly deal with raw byte vectors (`hidl_vec<uint8_t>`). Object lifecycles for returned `C2Param`s depend heavily on the continuous existence of the underlying blob.

## 2. Requirements Mapping

### System Requirements
- Isolate the internal Android Codec2 framework C++ types from the explicitly versioned Treble HIDL API types to ensure binary stability.
- Handle efficient serialization and deserialization of parameters, work items, and block traits.

### Component & Class Requirements
- **Invariants:**
  - `objcpy()` functions must completely populate the target structure or return false on failure.
  - Pointers returned by `parseParamsBlob` must precisely index into the provided `blob` payload memory.
- **Behaviors:**
  - Facilitate Graphic BufferQueue migrations via `beginTransferBufferQueueBlock` and `endTransferBufferQueueBlock`.

### Interface Requirements
- Expose strongly-typed overloaded `objcpy()` methods for `C2SettingResult`, `C2ParamDescriptor`, `C2FieldSupportedValuesQuery`, `C2Component::Traits`, and `C2Work`.
- Provide translation between `bufferpool::V2_0::ResultStatus` and `c2_status_t`.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **New Types:** When a new struct is introduced in the HIDL file (e.g., in a minor version bump), a corresponding `objcpy` overload should be added here.
- **Buffer Pool Sync:** If updating buffer pool connection logic in `DefaultBufferPoolSender`, verify `mMutex` accurately protects connection ID lookup and timestamp verification.

### Regression Prevention
- **Memory Safety:** When editing `parseParamsBlob` or `copyParamsFromBlob`, you must rigorously bounds-check the lengths extracted from the HIDL blobs against the actual vector dimensions to prevent buffer overruns or exploitable memory violations from arbitrary HAL clients.
- **Pointer Lifetime:** Remind developers that `C2Param*` items extracted via `parseParamsBlob` are backed by the HIDL vector payload and will dangle instantly if the vector is destroyed. Use `copyParamsFromBlob` when object longevity is required.
