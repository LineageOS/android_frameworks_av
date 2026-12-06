# Codec2 Component & State Engine Architecture

The `C2Component` forms the execution core of the Codec2 framework. While parameters define the configuration and block pools provide the memory, the Component is the actual engine performing the media encoding or decoding.

---

## 1. Interface vs. Engine Separation

Codec2 enforces a strict architectural separation between a component's capabilities and its execution engine:
*   **`C2ComponentInterface`**: A lightweight, independently queryable interface. It defines what parameters the component supports, its valid setting ranges (Constraints), and its dependencies. The framework can instantiate *just* the interface to query capabilities without allocating heavy hardware resources.
*   **`C2Component` (Engine)**: The physical execution environment. It holds the active thread pools, hardware locks, and codec contexts required to process data.

---

## 1.1 Codec2 Interface Versions (HAL)

Codec2 exposes a Hardware Abstraction Layer (HAL) for System-on-Chip (SoC) vendors to plug in their hardware codecs. These are located in `hardware/interfaces/media/c2/`.

*   **HIDL `@1.0`**: The initial release of the Codec2 HAL (introduced in Android 10).
*   **HIDL `@1.1`**: Incremental update introducing new allocator features and parameter configurations.
*   **HIDL `@1.2`**: Further refinements for buffer management and secure playback.
*   **AIDL (`aidl`)**: The modern Android Interface Definition Language version of the HAL. Android is transitioning all HALs from HIDL to AIDL for better stability, build speed, and IPC efficiency.

---


## 2. Deep Dive: Component State Machine & Dynamic Format Adaptation

### Component Lifecycle State Machine:

<pre class="mermaid">
stateDiagram-v2
    [*] --> UNLOADED
    UNLOADED --> LOADED: createComponent()
    LOADED --> RUNNING: start()
    RUNNING --> FLUSHED: flush()
    FLUSHED --> RUNNING: resume / queue()
    RUNNING --> TRIPPED: Bitstream format/resolution change
    TRIPPED --> RUNNING: reconfigure() & resume
    RUNNING --> ERROR: flagError()
    ERROR --> UNLOADED: release() / reset()
    RUNNING --> STOPPED: stop()
    STOPPED --> UNLOADED: release()
</pre>

### Dynamic Resolution Change Flow:

<pre class="mermaid">
sequenceDiagram
    autonumber
    participant Client as CCodec
    participant Comp as C2Component
    participant Output as Component Output Queue

    Client->>Comp: queue() [Frame N with new resolution bitstream]
    Comp->>Comp: Detects SPS/PPS header mismatch
    Comp->>Client: onWorkDone() [Tripped flag set, empty output]
    Note over Comp: Component enters "Tripped" sub-state.
    Client->>Comp: Query new format parameters via Interface
    Client->>Client: Re-allocates graphic surface slots for new size
    Client->>Comp: configure() [Applies new format]
    Comp->>Output: Resumes processing Frame N with new setup
</pre>

1.  **Detection**: The low-level driver parses an input frame and detects that the bitstream requires a larger resolution than currently configured.
2.  **Tripping**: Instead of crashing or dropping the frame, the component sets a "Tripped" status flag on the output `C2Work` package and halts processing.
3.  **Adaptation**: `CCodec` intercepts the tripped work item. It queries the component for the newly detected format, tears down the old Surface queue slots, negotiates a new layout with the Window Manager, and pushes the new configuration back down.
4.  **Resumption**: The component seamlessly resumes processing from the exact frame that tripped it.

---

## 3. Drain Modes & EOS Handshakes

Terminating a stream cleanly requires ensuring that all residual frames held inside the codec's internal reordering caches (like B-frames in AVC/HEVC) are successfully flushed out.

*   **`flush()`**: Instantly drops all pending work. Used for seeking. Any data currently inside the hardware engine is discarded.
*   **`drain(DRAIN_COMPONENT_WITH_EOS)`**: Signals the component to process all remaining queued work and append an End-Of-Stream (EOS) flag to the final output buffer.
    *   The component will continue firing `onWorkDone` callbacks until its internal queues are completely empty.
    *   The framework tracks these works via `PipelineWatcher`. Once the EOS-tagged work returns, the framework transitions the state safely to Stopped.

---

## 4. In-Process Software Codecs (APEX)

To bypass the power and performance penalties associated with IPC calls required by sandboxed codecs, Android Codec2 introduces **mainline-updatable in-process software codecs** shipped via APEX modules.

A new strict security model dictates when a codec can run safely inside the application process:
*   **Rust-based Codecs**: Guaranteed by memory safety, these can be safely instantiated inside any application process. They are flagged with the **`MEMORY_SAFE`** constant.
*   **C++ Codecs**: Kept isolated by default unless explicitly operating on non-malicious inputs. They expose the **`TRUSTED_CONTENT_ONLY`** security constant, restricting them to secure domains.

---

## 5. Tunneling Architecture

Components can be explicitly linked together via **Tunneling**, connecting the raw output of one component directly into the input of another. This eliminates the framework routing entirely, allowing hardware decoders to communicate directly with hardware renderers, executing on-demand decoding and complex frame reordering strategies entirely within the vendor driver boundary.
