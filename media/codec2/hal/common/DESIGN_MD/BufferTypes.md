# BufferTypes (`BufferTypes.h` / `BufferTypes.cpp` / `ParamTypes.h`)

## System Implementation & Architecture
The `BufferTypes` module is the serialization and translation backbone of the Codec2 HAL. It provides highly-templated `objcpy` functions to translate data structures between the native Codec2 framework (`C2Work`, `C2Buffer`, `C2Param`, `C2FrameData`) and their corresponding HIDL or AIDL IPC representations.

### Configurations
This component does not have any specific configuration parameters or system properties. Its behavior is strictly determined by the types and values of the Codec2 structures passed to it.

### Component Overview
- **`BufferTypes`:** Handles the translation of buffers (`C2LinearBlock`, `C2GraphicBlock`), configuration parameters, and metadata.
- **`ParamTypes`:** Specifically targets the translation of `C2Param` structures, dealing with parameter blobs, alignment requirements, and value conversions.
- **`BufferPoolSender`:** An interface used within buffer translations to send block pool data across processes cleanly.

### Data Flow & Timing
1. The framework prepares a request (e.g., `C2Work`).
2. The HAL invokes `objcpy(Destination, Source, ...)`.
3. `BufferTypes` recurses through the data structures:
    - Extracts `C2Param` blobs, validates size and alignment (64-bit alignment).
    - Maps `C2Fence` and native handles.
    - Interfaces with `BufferPoolSender` to share block pool memory securely.

### State & Lifecycle
This component is mostly stateless. Functions are provided as static/global templates. The lifecycle of the copied objects is tied to the scope of the destination structs. Careful attention is given to ownership, particularly for file descriptors and hardware buffers, ensuring they are not double-freed.

## Requirements Mapping
- **Component Requirements:** Must successfully marshal native handles and fences without corrupting the reference counting mechanisms in `C2BlockPool` or `BufferQueue`.
- **Interface Requirements:** Must support both Deep Copy (for configuration blobs) and Shallow Copy/Handle Sharing (for heavy buffer data).

## Guidelines for Safe Extension
- **Alignment:** Any newly added C2 parameters must strictly adhere to the 64-bit alignment rule enforced in `ParamTypes.h`. Use `_createParamsBlob` and `_copyParamsFromBlob` rather than writing custom parsing logic.
- **Handle Ownership:** When adding support for a new buffer type, ensure that the `C2Fence` and `native_handle_t` ownership semantics remain identical to existing blocks (e.g., `C2GraphicBlock`).
