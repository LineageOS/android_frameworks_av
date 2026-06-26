# InputBufferManager

## 1. System Implementation, Architecture & Behavior

- **Configurations:**
  - `mNotificationIntervalNs`: Defines the interval (in nanoseconds) at which the background thread batches and sends IPC notifications. Throttles IPC calls to prevent flooding the binder thread pools. Default is 1ms.

### Component & Class Overviews
The `InputBufferManager` is a singleton manager responsible for tracking the lifecycle of input buffers passed across the Treble boundary from client to codec. When an input buffer is no longer referenced in the codec process, the manager notifies the remote client via an IPC callback (`onInputBuffersReleased()`) on the `IComponentListener`.

### System Interactions
- **Components:** `Component` calls `registerFrameData` on queueing work, and `unregisterFrameData` when aborting/flushing work.
- **IComponentListener:** Receives `onInputBuffersReleased()` death notifications, aggregated to minimize IPC traffic overhead.
- **C2Buffer:** Tracks `C2Buffer` destructions using `onBufferDestroyed` callback hooks.

### Data Flow & Timing
To optimize IPC frequency, `InputBufferManager` batches notifications on a background thread.
```mermaid
sequenceDiagram
    participant Component
    participant InputBufferManager
    participant C2Buffer
    participant MainThread (InputBufferManager)
    participant Client (IComponentListener)

    Component->>InputBufferManager: registerFrameData(listener, input)
    InputBufferManager->>InputBufferManager: Adds to mTrackedBuffersMap

    Note over C2Buffer: Sometime later...
    C2Buffer->>InputBufferManager: onBufferDestroyed()
    InputBufferManager->>InputBufferManager: Add to pending DeathNotifications
    InputBufferManager->>MainThread: condition_variable signal

    MainThread->>MainThread: wait for mNotificationIntervalNs
    MainThread->>Client: onInputBuffersReleased(buffers)
```

### State & Lifecycle Management
- **Tracking:** Maintains `mTrackedBuffersMap` mapping a listener and frame index to a set of tracked buffers.
- **Thread:** Spawns a background `std::thread` (`mMainThread`) upon initialization that loops to process and send death notifications.
- **Notifications Queue:** `mDeathNotifications` holds pending notification metadata. If the notification interval has elapsed since the last sent notification for a listener, it fires `onInputBuffersReleased()`.
- **Teardown:** `unregisterFrameData` proactively clears tracking for a specific listener or frame, preventing erroneous or duplicate callbacks when a component is reset.

## 2. Requirements Mapping

### System Requirements
- Ensure remote Treble clients securely and accurately regain control of their input memory buffers once the codec is done with them.
- Throttle IPC calls to avoid flooding the binder thread pools.

### Component & Class Requirements
- **Invariants:**
  - The singleton instance (`sInstance`) must remain valid for the lifetime of the HAL process.
  - No buffer destruction callback should be dropped unless explicitly unregistered.
- **Behaviors:**
  - Safely synchronize all internal maps and notification queues using `mMutex`.
  - Batch notifications to observe `mNotificationIntervalNs` interval (default 1ms).

### Interface Requirements
- `registerFrameData`: Traverse a `C2FrameData` object and correctly hook destruction callbacks to each `C2Buffer`.
- `unregisterFrameData`: Strip destruction callbacks for specified frames or listeners safely.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Tuning IPC:** `setNotificationInterval` can be adjusted if binder traffic profiling shows too many callbacks. Any modification to `InputBufferManager` must carefully respect the background `mMainThread`'s locking strategy.
- **Data Structures:** When modifying `TrackedBuffer` or `DeathNotifications`, ensure standard copy constructors and assignment operators perform properly as these are pushed across nested maps and vectors.

### Regression Prevention
- **Race Conditions:** `mMutex` protects `mTrackedBuffersMap`, `mTrackedBufferCache`, and `mDeathNotifications`. Re-entrancy from destruction callbacks must be handled carefully. Avoid calling into unknown client code (e.g., executing the IPC callback) while holding `mMutex`.
- **Dangling Pointers:** `TrackedBuffer` stores a `std::weak_ptr<C2Buffer>` and a `wp<IComponentListener>` to prevent stalling garbage collection of the actual buffers or listeners. Do not change these to strong pointers.
