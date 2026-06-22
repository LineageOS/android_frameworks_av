# InputSurface Subsystem Documentation

## 1. System Implementation, Architecture & Behavior

### Configurations
- This is the subsystem overview document. Specific configuration parameters like `ImageConfig`, `StreamConfig`, and `WorkStatusConfig` are documented in `InputSurface.md`.

This subsystem manages the integration of Android Native Windows (`ANativeWindow` via `AImageReader`) with Codec2 components (video encoders). It allows external producers (like a Camera or Screen Recorder) to feed graphics buffers directly into a Codec2 hardware or software encoder without manual CPU copies.

### System Architecture

```mermaid
sequenceDiagram
    participant Producer
    participant InputSurfaceSource
    participant Codec (InputSink)

    Producer->>InputSurfaceSource: queueBuffer(ANativeWindow)
    Note over InputSurfaceSource: onFrameAvailable()
    InputSurfaceSource->>InputSurfaceSource: acquireBuffer_l()
    InputSurfaceSource->>Codec: submitBuffer_l (C2Work)

    Note over Codec: Encodes frame

    Codec->>InputSurfaceSource: onInputBufferEmptied()
    InputSurfaceSource->>InputSurfaceSource: releaseBuffer()
```

## Classes
- **`InputSurface`**: The AIDL endpoint (`IInputSurface`) that clients interact with. It delegates the core media pipeline work to `InputSurfaceSource` while handling parameter configuration (`StreamConfig`, `WorkStatusConfig`, `ImageConfig`).
- **`InputSurfaceSource`**: The actual state machine and buffer queue engine. It listens to `AImageReader` and feeds the C2 component.
- **`InputSurfaceConnection`**: Represents an active binding between an `InputSurface` and a Codec2 `IInputSink` (typically an encoder).

## Extensions & Modifications
When modifying the `inputsurface` logic:
- Ensure the reference count of graphics buffers is handled securely. Buffers are leased from the producer and must be cleanly released back to `AImageReader` once the codec completes its work.
- Frame drop logic (`FrameDropper`) and time adjustments (Slow motion/Time lapse) operate asynchronously. Do not introduce blocking waits inside `onFrameAvailable` callbacks.
