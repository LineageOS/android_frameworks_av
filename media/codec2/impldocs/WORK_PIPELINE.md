# Codec2 Work Transaction Pipeline (`C2Work`)

Codec2 completely shifts away from legacy OpenMAX state-based buffer handshakes. Instead, it utilizes a functional, transactional data-driven pipeline where all operations are modeled as **Work Items** (`C2Work`).

---

## 1. Anatomy of a C2Work Package

A `C2Work` object is an atomic, self-contained transaction containing everything required to process a single logical unit of media (typically one frame).

It consists of three main segments:
*   **Input (`C2FrameData`)**: Contains the source `C2Buffer` (with actual memory blocks), timestamp ordinals, and input metadata.
*   **Worklets (`std::vector<C2Worklet>`)**: A chain of processing steps. (Currently, most components only implement a single worklet per work item).
    *   Each worklet defines the *tunings* (parameters) to apply.
    *   **Dynamic Output Buffer Allocation**: Provides empty placeholders for the output buffers. The framework dynamically allocates the required output buffers for each work item on-demand, relieving components from having to manage fixed output buffer pools.
*   **Result / Status**: Populated by the component upon completion to indicate success, error codes, or tripped states.

---

## 2. Dynamic Settings Binding (Per-Frame Parameters)

In legacy frameworks, changing a parameter (like bitrate) required pausing the engine, setting a global state, and resuming. This caused race conditions if frames were already in flight.

Codec2 supports **Dynamic Settings Binding**:
*   Configuration updates (e.g., instant bitrate overrides, dynamic HDR10+ metadata) are attached *directly* into the `C2Work::input::configUpdate` vector of a specific frame.
*   When the component processes that exact frame, it reads the parameter updates from the work item and applies them atomically.
*   This ensures perfectly frame-accurate metadata alignment without any global state locks.

---

## 3. Asynchronous Execution & Completion Handshakes

To maximize throughput and prevent binder thread starvation, the pipeline operates 100% asynchronously.

<pre class="mermaid">
sequenceDiagram
    autonumber
    participant Client as CCodec / Codec2Client
    participant Queue as C2Component Queue
    participant Worker as Component Background Thread
    participant Listener as IComponentListener

    Client->>Queue: queue(C2Work array)
    Note over Client: Returns immediately (Non-blocking)
    Queue->>Worker: Dispatch works to hardware/CPU
    Worker->>Worker: Decode / Encode...
    Worker->>Worker: Populate C2Work output fields
    Worker->>Listener: onWorkDone(completed C2Work)
    Listener-->>Client: Triggers surface render & clears PipelineWatcher
</pre>

### Batching & Dispatch:
1.  **Queueing**: The client bundles one or more `C2Work` packages and calls `component->queue_nb()`. This is strictly non-blocking.
2.  **Processing**: The driver's internal worker thread consumes the input buffers, generates the output buffers, and writes the results directly into the `C2Work` structure's output fields.
3.  **Completion (`onWorkDone`)**: The component fires an `onWorkDone` callback. To avoid overwhelming the Binder IPC channels during high-framerate playback (e.g., 120fps video), modern HALs batch these completion callbacks, returning arrays of completed works in a single unified message.
