# InputBufferManager.cpp / InputBufferManager.h

## Overview
`InputBufferManager` is a specialized, singleton utility designed to track input buffer lifecycles and issue delayed, batched death notifications over IPC to clients when buffers are no longer referenced by the codec process.

## 1. System Implementation, Architecture & Behavior

### Configurations
- This component does not have any dynamically configurable parameters. It relies on a constant `kDefaultNotificationIntervalNs` (typically 1ms) for its death notification batching interval, but this is not exposed as a configuration parameter.

## Responsibilities & Behavior
- **Tracking Buffers**: Registers and unregisters `C2FrameData` buffers via `registerFrameData()` and `unregisterFrameData()`.
- **Death Notification**: Listens for the destruction of `C2Buffer` instances. When an input buffer is completely dereferenced, it queues a notification.
- **IPC Optimization**: To avoid flooding the Binder interface with thousands of IPC calls, `InputBufferManager` batches notifications. It maintains a dedicated thread that processes pending death notifications at a configured interval (`kDefaultNotificationIntervalNs`, usually 1ms).

## Data Flow & Timing
1. `queue()` in `Component` calls `registerFrameData()`. The buffer is mapped to a `(listener, frameIndex, bufferIndex)` tuple.
2. The buffer traverses the Codec2 pipeline.
3. Once the codec drops the final reference to the `C2Buffer`, `onBufferDestroyed` is triggered.
4. The manager adds the buffer to a pending notification map (`mDeathNotifications`) and signals the background thread (`mOnBufferDestroyed.notify_all()`).
5. The background thread wakes up, aggregates all dead buffers for the given listener, and performs a single IPC call (`listener->onInputBuffersReleased()`).

## Requirements & Safe Extension
- **Background Thread**: The background thread (`mMainThread`) must be carefully managed. It relies on `std::condition_variable` and a wait mechanism tied to `mNotificationIntervalNs`.
- **Memory Safety**: Uses `std::weak_ptr` for both `IComponentListener` and `C2Buffer` to strictly avoid cyclic references or preventing a buffer/listener from being cleanly destructed.
- **Mutex Constraints**: The primary `mMutex` locks the buffer caches and notification queues. No outbound IPC calls must occur while holding `mMutex`.
