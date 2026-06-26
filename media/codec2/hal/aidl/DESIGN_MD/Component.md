# Component.cpp / Component.h

## Overview
`Component` provides the AIDL implementation for `IComponent`, acting as the primary execution wrapper around a `C2Component`. It translates AIDL-based work bundles and state management requests into internal Codec2 API calls.

## 1. System Implementation, Architecture & Behavior

### Configurations
- This component does not have any specific configuration parameters of its own. It acts as an execution wrapper and delegates all parameter configurations to the underlying `C2Component` via the `Configurable` interface.

## Responsibilities & Behavior
- **State Management**: Manages the core lifecycle commands: `start`, `stop`, `reset`, `release`.
- **Work Queueing**: Accepts `WorkBundle` from the IPC client, unpacks them into `C2Work`, and queues them into the underlying `C2Component`.
- **Block Pool Management**: Implements `createBlockPool` and `destroyBlockPool`. Maps AIDL-requested allocators to internal `C2BlockPool` implementations, retaining them in `mBlockPools` until destruction or component release.
- **Listener Management**: Maintains a weak reference to `IComponentListener` to issue asynchronous callbacks like `onWorkDone`, `onError`, and `onTripped`.
- **Multi-Access Unit Handling**: Integrates with `MultiAccessUnitHelper` for handling scenarios where multiple access units are processed together.

## Timing & Data Flow
When `queue(WorkBundle)` is called:
1. `Component` parses the `WorkBundle`.
2. Registers buffers with `InputBufferManager` to track input buffer lifecycles.
3. Submits `C2Work` to `C2Component::queue_nb()`.
4. Asynchronously, `C2Component` completes the work.
5. `Component::Listener::onWorkDone_nb` is invoked, which packages the output `C2Work` back into a `WorkBundle` and calls `IComponentListener::onWorkDone()`.
6. `InputBufferManager` is updated to unregister completed frames.

## Invariants & Constraints
- Must not block indefinitely in Binder threads; all internal `C2Component` calls are non-blocking (`_nb`).
- All `C2BlockPool` objects instantiated during the session MUST be freed upon `reset()`, `release()`, or component destruction.
- Deadlock Prevention: Outbound IPC callbacks to `IComponentListener` must be dispatched carefully, ensuring internal locks (like `mBlockPoolsMutex`) are NOT held during the IPC call.
