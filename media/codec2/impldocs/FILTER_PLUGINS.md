# Codec2 HAL Filter Plugin Subsystem (`FilterWrapper`)

The **Filter Plugin Subsystem** (located in `frameworks/av/media/codec2/hal/plugin/FilterWrapper.cpp` and `DefaultFilterPlugin.cpp`) provides an extensible SDK that allows OEMs and platform engineers to inject custom post-processing software or hardware filter components (such as HDR tone mapping, color space conversion, video scaling, or security encryption filters) directly into the Codec2 HAL execution pipeline.

---

## 1. Architectural Concept

Instead of embedding proprietary video processing algorithms inside monolithic vendor decoder drivers or patching Stagefright framework code, Codec2 decouples post-processing into **Filter Plugins**:

<pre class="mermaid">
graph LR
    CCodec["CCodec / Client"] -->|Binder Call| Wrapper["FilterWrapper"]
    Wrapper -->|Step 1: Core Decode| Decoder["Vendor C2 Decoder Component"]
    Decoder -->|Output Frame| Filter["Filter Plugin: HDR / Scale / Color"]
    Filter -->|Final Processed Frame| Wrapper
    Wrapper -->|Return Work| CCodec
</pre>

*   **`FilterWrapper`**: Intercepts `C2ComponentStore` creation requests. If a filter plugin is registered for a specific codec component, it wraps the component inside a `FilterWrapper` instance.
*   **Transparency**: The client (`CCodec`) communicates with the `FilterWrapper` as if it were a standard single `C2ComponentInterface` and `C2Component`, completely unaware that post-processing filters are chained internally.

---

## 2. Dynamic Discovery & Plugin SDK (`FilterPlugin_V1`)

Filter plugins are compiled as independent dynamic shared libraries (`.so`) implementing the standardized C++ plugin interface:

### Core Interfaces:
*   **`FilterPlugin_V1`**: Abstract entry point interface that defines plugin capability queries, supported parameter indices, and component factory hooks.
*   **`C2Component` / `C2ComponentInterface` Filtering**: The plugin provides its own wrapper interface that intercepts `process()`, modifying input/output `C2Work` graphic blocks on the fly.

### Registration:
1.  During platform initialization, `DefaultFilterPlugin` scans vendor partitions (e.g. `/vendor/lib64/libcodec2_plugin_*.so`).
2.  It queries each plugin's interface descriptor:
    *   **Target Codec Filters**: MIME types matched (e.g. `video/hevc`, `video/av01`).
    *   **Filter Operations**: HDR10+ to SDR conversion, sharpening, scaling, noise reduction.
3.  Matching plugins are registered into the `FilterWrapper` global plugin chain.

---

## 3. Work Chaining & Parameter Interception

When `CCodec` queues a work item to a wrapped component:

1.  **Input Handoff**: `FilterWrapper` passes the input bitstream to the underlying vendor decoder component (`C2Component::queue_nb`).
2.  **Intermediate Callback**: When the decoder completes raw decoding (`onWorkDone`), `FilterWrapper` intercepts the completed work item *before* notifying `CCodec`.
3.  **Filter Processing**: The output `C2GraphicBlock` is passed to `FilterPlugin::process()`. The plugin applies color transformation or dynamic scaling, writing the result into a new graphic block.
4.  **Final Handoff**: `FilterWrapper` replaces the graphic block in `C2Work::output` and fires the final `onWorkDone` callback up to `CCodec`.

---

## 4. Parameter Passthrough & Reflection

The `FilterWrapper` merges parameter interfaces:
*   It exposes the combined supported parameter set of both the base decoder and all active filter plugins.
*   Queries (`query_cs`) and configurations (`config_cs`) targeting base parameters (like bitrate or resolution) are routed down to the decoder interface.
*   Queries targeting filter parameters (like sharpening level or HDR tone-mapping curves) are captured and processed by the filter plugin interface.
