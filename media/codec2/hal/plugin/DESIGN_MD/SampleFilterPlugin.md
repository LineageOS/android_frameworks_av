# SampleFilterPlugin & Components

This directory contains `SampleFilterPlugin`, an example implementation of `FilterPlugin_V1`, and `SampleToneMappingFilter`, an example Codec2 filter component.

## System Implementation, Architecture & Behavior

### Architecture Overview
- **`SampleFilterPlugin`:** Implements `FilterPlugin_V1`. It provides a `SampleC2ComponentStore` containing a single filter: the tone mapping filter.
- **`SampleToneMappingFilter`:** A `C2Component` that converts HDR content to SDR using the Android `RenderEngine`.

### System Interactions
- **Registration:** `SampleFilterPlugin` registers the `SampleToneMappingFilter` in its `SampleC2ComponentStore`. It accurately reports the component's parameters via `describe()`.
- **RenderEngine:** `SampleToneMappingFilter` uses `renderengine::RenderEngine` to perform GPU-accelerated tone mapping from HDR (e.g. transfer 170M) to SDR (sRGB).

### Data Flow & Timing
```mermaid
sequenceDiagram
    participant Wrapper
    participant SampleToneMappingFilter
    participant RenderEngine

    Wrapper->>SampleToneMappingFilter: queue_nb(HDR work)
    SampleToneMappingFilter->>SampleToneMappingFilter: mQueue Condition wait
    Note over SampleToneMappingFilter: processLoop thread extracts work
    SampleToneMappingFilter->>RenderEngine: drawLayers(HDR GraphicBuffer -> SDR GraphicBuffer)
    RenderEngine-->>SampleToneMappingFilter: Wait for Draw Fence
    SampleToneMappingFilter-->>Wrapper: mListener->onWorkDone_nb(SDR work)
```
- Work is queued to `mQueue` asynchronously.
- A dedicated background thread (`processLoop`) dequeues work, extracts the GraphicBuffer, configures `RenderEngine` client composition layers, and blocks on the GPU draw fence.
- Once GPU processing is complete, the SDR buffer is attached to the work item and pushed via `onWorkDone_nb`.

### State & Lifecycle Management
- **Thread Management:** `SampleToneMappingFilter` starts `mProcessingThread` during `start()`, and joins it during `stop()`, `reset()`, or `release()`. State is guarded by `mStateMutex`.
- **RenderEngine Lifecycle:** The `RenderEngine` instance is created inside `processLoop` and lives for the duration of the processing thread.

### Configurations
- Configurations:
  - `C2_PARAMKEY_OUTPUT_BLOCK_POOLS`: Defines the block pool used to allocate the output SDR GraphicBuffers.
  - `C2_PARAMKEY_HDR_STATIC_INFO`: Provides HDR static metadata (max mastering luminance and max content luminance) to configure the RenderEngine tone mapper. Depends on the source video stream containing HDR static info.
  - `C2_PARAMKEY_COLOR_ASPECTS` & `C2_PARAMKEY_COLOR_ASPECTS.request`: Input color aspects determine the source dataspace used by the RenderEngine. The requested color aspects determine if the filter overrides the output transfer function (e.g., converting to `TRANSFER_170M` SDR).
  - `C2_PARAMKEY_VENDOR_ULTIMATE_ANSWER`: A custom vendor parameter for demonstration purposes. Its operational impact is limited to logging the configured value.

## Requirements Mapping

### Class Requirements
- **`SampleFilterPlugin`:** Must accurately implement `isFilteringEnabled` to return `true` only when the upstream component is configured for HDR output (e.g. `TRANSFER_170M`) and the client requested SDR formatting.
- **`SampleToneMappingFilter::Interface`:** Must declare correct input/output formats (GraphicBuffer) and provide valid `dataspace` and HDR static info extractors for the RenderEngine configuration.

## Guidelines for Safe Extension & Updates

### Extension & Modification
- **Custom Filters:** Developers can use `SampleFilterPlugin` as a template for building their own filter plugins. Implement a custom `C2Component`, register it in the `SampleC2ComponentStore`, and define `DESCRIPTOR`.
- **GPU processing:** `RenderEngine` operations can block. Performance-critical applications should consider asynchronous fence delivery (`Fence::NO_FENCE` handling) to improve pipeline throughput rather than waiting synchronously.

### Regression Prevention
- **Invariants:**
  - `mQueueCondition.notify_all()` must be called during state changes (stop/reset/release) to prevent the `processLoop` thread from hanging.
  - The `mListener` object must only be invoked when the component state is `RUNNING` or draining.
