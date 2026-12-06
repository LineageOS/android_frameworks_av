# MultiAccessUnitHelper

## System Implementation & Architecture
The `MultiAccessUnitHelper` enables "Large Frame" (multi-access-unit) processing for Codec2 components. It reduces Binder/IPC overhead by allowing the client to send multiple compressed frames (access units) in a single large buffer, which this helper then splits up for the component. It also aggregates the output frames back into a single large buffer.

### Configurations
- **`C2_PARAMKEY_OUTPUT_LARGE_FRAME` (`C2LargeFrame::output`):**
  - **`maxSize` (Parameter):**
    - **Impact:** Specifies the maximum size limit for the gathered output large frame buffer (`C2LinearBlock`). The helper stops gathering and finalizes the output when this size limit is reached. Setting this to `0` dynamically disables Large Frame processing (though toggling is disallowed if buffers are already in-flight).
    - **Dependencies:** Constrained internally to a hardcoded `MAX_SUPPORTED_SIZE`. For encoders, it is also constrained by the component's `C2StreamMaxBufferSizeInfo::input`. If `maxSize` is smaller than `thresholdSize`, it is overridden to match `thresholdSize`.
  - **`thresholdSize` (Parameter):**
    - **Impact:** Specifies the threshold size above which the gathered output buffer is considered complete and is dispatched back to the framework, even if `maxSize` hasn't been reached yet.
    - **Dependencies:** If `maxSize < thresholdSize`, `maxSize` takes the value of `thresholdSize`.

### Component Overview
- **`MultiAccessUnitHelper`**: The main class handling the logic.
- **`MultiAccessUnitInterface`**: An interface exposing the necessary `C2LargeFrame` configurations (`maxSize`, `thresholdSize`) to control how gathering/scattering is performed.

### Data Flow & Timing
1. **Scatter:** When `scatter()` is called, the helper extracts multiple access units from the `C2Work` using `C2AccessUnitInfos`. It creates individual `C2Work` items for the underlying codec and replaces their frame IDs with internal generated IDs.
2. **Process:** The component processes these individual frames asynchronously.
3. **Gather:** As the component calls `onWorkDone`, `gather()` is invoked. The helper uses `mFrameHolder` to match the returned frame IDs. Output buffers are appended into a larger `C2LinearBlock` (allocated from a `C2BlockPool`).
4. **Finalize:** Once the `thresholdSize` is met, or an End-Of-Stream (EOS) is reached, the large buffer is finalized and dispatched back to the HAL framework.

### State & Lifecycle Management
- **Initialization:** Requires a valid `C2BlockPool` to allocate the gathered output buffers.
- **State (`mFrameHolder`):** Tracks the mapping between the original input frame index (from the client) and the scattered frame indexes sent to the component.
- **Thread Safety:** Uses `std::mutex mLock` to protect `mFrameHolder`. `scatter`, `gather`, and `flush` can be called from different thread contexts.

## Requirements Mapping
- **Component Requirements:** The component must implement `C2StreamMaxBufferSizeInfo`. The helper uses this to ensure it does not exceed the maximum allowed buffer size when scattering or gathering.
- **Behavioral Constraints:** The helper must properly propagate configuration updates and CSD (Codec Specific Data) alongside the gathered buffers. It must accurately reconstruct timestamps based on the scatter metadata or component output.

## Guidelines for Safe Extension
- **Modifying State Logic:** Any updates to `scatter` or `gather` must be thoroughly vetted for thread safety. `mFrameHolder` must not be left with dangling frames, which would lead to memory leaks or stalled pipelines.
- **Regression Prevention:** When flushing (`flush()`), always accurately match and remove the scattered frames from `c2flushedWorks`. Failure to do so will result in mismatched output responses post-flush. Ensure that dynamic toggling of the Large Frame feature (`mMultiAccessOnOffAllowed`) handles in-flight frames safely.
