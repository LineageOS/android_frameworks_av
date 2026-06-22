# InputSurfaceSource.cpp / InputSurfaceSource.h

## 1. System Implementation, Architecture & Behavior

### Configurations
- This component does not expose direct AIDL configurable parameters itself, but acts upon the configurations passed down from `InputSurface` (such as `ImageConfig`, `StreamConfig`, and `WorkStatusConfig`).
- Impacts: Uses `ImageConfig` to configure the underlying `AImageReader`. Uses `StreamConfig` to implement timestamp manipulation, frame drops, and frame repeats.

## Overview
`InputSurfaceSource` is the core engine connecting an `AImageReader` to a Codec2 `IInputSink`. It is responsible for bridging asynchronous graphics buffer availability (`onFrameAvailable`) with the Codec2 input buffer queues.

## Responsibilities & Behavior
- **AImageReader Management**: Configures and manages the `AImageReader` and its listener callbacks.
- **Buffer Flow Control**:
  - `onFrameAvailable`: Triggered when the producer queues a new frame. Acquires the buffer and queues it internally (`mAvailableBuffers`).
  - `onInputBufferAdded` / `onInputBufferEmptied`: Triggered when the codec indicates it is ready for more input. Maps an acquired graphics buffer to the codec.
- **Frame Rate & Timestamp Management**:
  - Implements complex media logic like slow-motion or time-lapse via `calculateCodecTimestamp_l`.
  - Supports dynamic suspending (`setSuspend`), frame dropping (to enforce `setMaxFps`), and frame repeating (to enforce a minimum FPS).
- **End of Stream**: `signalEndOfInputStream()` injects an EOS flag into the pipeline once the producer is finished.

## State & Lifecycle Management
- Tracks the codec state (`mExecuting`). Buffers are only submitted if the codec is executing and an empty codec buffer slot (`mFreeCodecBuffers`) is available.
- Graphics buffers (`VideoBuffer`, `AcquiredBuffer`) are strictly reference counted to ensure they are returned to `AImageReader` (`releaseBuffer`) the moment the codec finishes processing them.

## Timing & Data Flow
1. Producer writes to `ANativeWindow`.
2. `AImageReader` invokes `onFrameAvailable()`.
3. `InputSurfaceSource` calls `acquireBuffer_l()`, taking ownership of the graphics buffer.
4. If `mExecuting` is true and `mFreeCodecBuffers` is non-empty, `fillCodecBuffer_l()` is called.
5. A `C2Work` item is generated, wrapping the buffer, and sent to the codec (`submitBuffer_l`).
6. Codec finishes and calls `onInputBufferEmptied()`.
7. `InputSurfaceSource` releases the buffer back to the `AImageReader`.

## Guidelines for Safe Extension
- **Threading & Synchronization**: The class is heavily multi-threaded (Binder threads, AImageReader callback threads, Codec callbacks). All mutable state (queues, variables) must be rigorously protected by `mMutex`.
- **Buffer Leaks**: Never fail to invoke `releaseBuffer()` on acquired buffers. Failing to do so will stall the producer pipeline (starving `AImageReader`).
- **Timestamp Ordering**: Ensure timestamps strictly increase. Frame drop/repeat logic relies heavily on predictable monotonic timestamps.
