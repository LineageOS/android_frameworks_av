# CCodec Implementation Details

## Overview
`CCodec` is the core bridge class in `sfplugin` that connects the standard Android Media Framework (`MediaCodec`, via `CodecBase`) to the Codec 2.0 (C2) HAL architecture. It acts as the primary orchestrator for a Codec 2.0 component instance, handling state transitions, parameter configurations, and delegating buffer management to the `CCodecBufferChannel`.

## 1. System Implementation, Architecture & Behavior

- Configurations: `CCodec` delegates the heavy lifting of parameter parsing to `CCodecConfig`. The configuration parameters alter:
  - Codec format: Media types, dimensions, sample rates.
  - Operating Rate: Fast-forward, slow-motion capabilities.
  - Tunneled Playback: Configuring Sideband streams if the device supports tunneled video playback.
  - Resource Management: Tracks global resources available via `CCodecResources`.

## System & Component Requirements
*   **System Requirements**: The system must provide an active, responsive `MediaCodec` framework loop and an accessible, stable Codec 2.0 HAL. The component assumes asynchronous execution and robust timeout mechanisms across boundaries.
*   **Component Requirements**: The Codec 2.0 component must correctly implement the HAL state machine and respond to control commands without permanently blocking.
*   **Class Requirements**: `CCodec` is required to mediate all configuration and lifecycle commands securely, intercepting hardware hangs via timeout (e.g., `mDeadline`) to prevent unrecoverable Application Not Responding (ANR) crashes. It must remain strictly synchronized internally regarding state transitions.
*   **Interface Requirements**: It must precisely fulfill the `CodecBase` interface expected by `MediaCodec`, executing state transitions without deadlocks and propagating asynchronous `onMessageReceived` commands correctly to its subcomponents (`CCodecBufferChannel` and `CCodecConfig`).

## System Interaction
`CCodec` sits between the application-facing `MediaCodec` and the underlying `Codec2Client` (which communicates with the C2 HAL).
*   **MediaCodec / CodecBase:** It inherits from `CodecBase` and receives lifecycle commands (allocate, configure, start, stop, flush, release) and parameter updates (via AMessage) from `MediaCodec`.
*   **CCodecBufferChannel:** Delegates all buffer queueing, dequeueing, and pipeline synchronization.
*   **CCodecConfig:** Delegates translation and application of format parameters and configurations.
*   **Codec2Client:** Interfaces with the actual C2 component (hardware or software) through HIDL/AIDL.
*   **Surface:** Interacts with standard `Surface` (IGraphicBufferProducer) for video decoding/encoding when dealing with surface-based I/O.

## Data Flow & Timing (Control Plane)
While `CCodecBufferChannel` handles the heavy data/buffer flow, `CCodec` acts as the control plane. It processes asynchronous messages from the `MediaCodec` looper and manages timing timeouts.

### Initialization & State Transition Sequence
The following sequence diagram illustrates the complex asynchronous control flow when the application configures and starts the codec.

```mermaid
sequenceDiagram
    participant App as MediaCodec
    participant CCodec
    participant Config as CCodecConfig
    participant Channel as CCodecBufferChannel
    participant HAL as Codec2Client

    App->>CCodec: allocate()
    activate CCodec
    CCodec->>HAL: CreateComponent()
    CCodec->>Channel: setComponent()
    CCodec-->>App: onAllocated()
    deactivate CCodec

    App->>CCodec: configure(AMessage)
    activate CCodec
    CCodec->>Config: updateConfiguration()
    Config->>HAL: querySupportedParameters & configure
    CCodec-->>App: onConfigured()
    deactivate CCodec

    App->>CCodec: start()
    activate CCodec
    CCodec->>Channel: start()
    Channel->>HAL: start()
    CCodec->>CCodec: mState.set(RUNNING)
    CCodec-->>App: onStartCompleted()
    deactivate CCodec
```

### Timing Constraints
`CCodec` utilizes a `Mutexed<NamedTimePoint>` (`mDeadline`) to enforce strict timeout constraints on HAL operations. If the HAL hangs during a state transition (e.g., `stop` or `release`), `CCodec` will intercept the timeout and forcefully unblock the framework to prevent application Application Not Responding (ANR) crashes.

## State Management
`CCodec` maintains a robust state machine modeled after `MediaCodec`'s lifecycle. State is protected by a `Mutexed<State>` structure.
The core states include:
*   `RELEASED`: Initial state, or after a full release. No C2 component is allocated.
*   `ALLOCATED`: The C2 component is allocated but not yet running.
*   `FLUSHED`: The component is running but has no active work in the pipeline (e.g., right after `start` or `flush`).
*   `RUNNING`: The component is actively processing buffers.

It also maintains transitional states (`ALLOCATING`, `STARTING`, `STOPPING`, `FLUSHING`, `RESUMING`, `RELEASING`) to prevent race conditions during asynchronous operations. Work items returning from the C2 component are queued in `mWorkDoneQueue` (also protected by a mutex).

## Life Cycle
*   **Initialization (`allocate`, `configure`, `start`)**:
    *   `allocate`: Creates the `Codec2Client::Component` and the `CCodecBufferChannel`.
    *   `configure`: Translates the initial `AMessage` format into C2 parameters using `CCodecConfig`.
    *   `start`: Transitions the C2 component to the running state and signals the buffer channel to start accepting buffers.
*   **Tearing Down (`stop`, `flush`, `release`)**:
    *   `stop`/`flush`: Stops the underlying C2 component, clearing pending work. `CCodecBufferChannel` is flushed.
    *   `release`: Fully destroys the C2 component, unblocks any waiting threads, and transitions to `RELEASED`. A "stuck" release mechanism (`initiateReleaseIfStuck`) exists if the HAL hangs.
## Interface Usage & Error Handling
*   **API Utilization**: The `MediaCodec` framework interacts with `CCodec` exclusively via asynchronous message passing (`onMessageReceived`). Methods like `initiateAllocateComponent` or `initiateStart` push messages to the internal looper, which then execute the synchronous internal functions (`allocate`, `start`).
*   **Error Protocols**:
    *   `tryAndReportOnError`: A generic lambda wrapper used throughout `CCodec`. It executes a target job and checks the returned `c2_status_t`.
    *   If a fatal error is detected (e.g., HAL crash or corruption), it calls `mCallback->onError()`, which propagates a `MediaCodec.CodecException` up to the Java/App layer, forcing the codec into an unrecoverable error state.
    *   `initiateReleaseIfStuck`: A fallback protocol invoked if the `mDeadline` timer expires.



## Guidelines for Safe Extension & Updates

### Extension & Modification
*   **State Machine Boundaries:** When introducing new capabilities to `CCodec`, ensure that any command executed on the hardware is tightly bound to a valid state in the internal state machine (`mState`). Do not send commands when the HAL is in `RELEASED` or `ERROR` states.
*   **Deadlines:** Always encapsulate asynchronous HAL setup steps within the `mDeadline` protection mechanism to avoid permanently deadlocking the calling framework.

### Regression Prevention
*   **Message Looper Invariants:** Do not execute potentially blocking native HAL operations directly from the public interfaces (`start`, `stop`). All transitions MUST be dispatched through the internal `AMessage` looper (`onMessageReceived`) to prevent thread contention with the MediaCodec user threads.
*   **Resource Leaks:** Ensure that any newly allocated objects (especially those passed to `CCodecBufferChannel`) are explicitly torn down inside `release()` and `freeNode()`.
