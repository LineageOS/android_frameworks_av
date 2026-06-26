# Codec2 Filter Plugin System

This directory contains the Codec2 filter plugin system for Android's media framework. The filter plugin system allows OEMs and vendors to inject custom processing stages (filters) transparently into the Codec2 decoding pipeline.

## System Implementation, Architecture & Behavior

### Architecture Overview
The system relies on dynamically loading a vendor-provided filter plugin (`libcodec2_filter_plugin.so`) via the `DefaultFilterPlugin`. This plugin conforms to the `FilterPlugin_V1` API. When a Codec2 decoder is created, the framework checks if it is an image or video decoder and uses `FilterWrapper` to potentially wrap the underlying decoder component and its interface.

### System Interactions
1. **Loading Plugin:** The framework instantiates `DefaultFilterPlugin` which uses `dlopen` to load the vendor filter plugin.
2. **Wrapping Component:** When a decoder is created, `FilterWrapper::maybeWrapComponent` and `FilterWrapper::maybeWrapInterface` intercept the instantiation.
3. **Chaining:** `FilterWrapper` queries the plugin for available filter components (via `FilterPlugin_V1::describe`). If filtering is enabled for the current configuration, it creates a chain of components: `Decoder -> Filter 1 -> Filter 2 -> ... -> Client`.
4. **Parameter Propagation:** `WrappedDecoderInterface` ensures that `query_vb` and `config_vb` calls propagate configuration seamlessly back and forth between the client, the filters, and the underlying decoder.

### Data Flow & Timing
```mermaid
sequenceDiagram
    participant Client
    participant FilterWrapper
    participant Decoder
    participant Filter1

    Client->>FilterWrapper: queue_nb(work)
    FilterWrapper->>Decoder: queue_nb(work)
    Decoder-->>FilterWrapper: onWorkDone_nb(work)
    Note over FilterWrapper: PassingListener intercepts
    FilterWrapper->>Filter1: queue_nb(work)
    Filter1-->>FilterWrapper: onWorkDone_nb(work)
    Note over FilterWrapper: LastListener intercepts
    FilterWrapper-->>Client: onWorkDone_nb(work)
```

Data flows asynchronously. Work items are passed to the initial decoder. As worklets complete, they are handed off sequentially to the chained filters by `PassingListener` instances until the final filter notifies the client via `LastListener`.

### State & Lifecycle Management
- **Initialization:** `FilterWrapper` initializes the filter components by retrieving `C2ComponentStore` from the plugin, identifying candidate filters, and wrapping the C2 component interfaces.
- **Start/Stop/Reset/Release:** Lifecycle methods on the `WrappedDecoder` are propagated to the underlying decoder and all active filters. If any filter fails to start/stop, the wrapper transitions into a corrupted state to prevent incoherent states.
- **Teardown:** When the `WrappedDecoder` is destroyed or released, it releases all sub-components. `DefaultFilterPlugin` calls the plugin's destroy function and closes the dynamically loaded library handle upon its destruction.

### Configurations
- Configurations: The overall plugin framework transparently forwards configurations from the client to the underlying Codec2 decoder and any active filters. The framework itself does not define configurations, but delegates them to the specific implementations within the filter plugins (e.g., tone mapping parameters, output formats).

## Requirements Mapping (System, Components, Classes, and Interfaces)

### System Requirements
- **Transparency:** The client must not be aware that filtering is occurring. The component should behave exactly like the underlying decoder, but with modified output or accepted parameters.
- **Zero-overhead when disabled:** If filters are not active, they should be bypassed without performance penalty.

### Component & Class Requirements
- `FilterPlugin_V1`: Must expose C-linkage creation/destruction methods and provide a `C2ComponentStore` to fetch filters.
- `FilterWrapper`: Must safely multiplex `C2Component` and `C2ComponentInterface` methods. Must handle thread-safe state transitions and parameter back-propagation.
- `DefaultFilterPlugin`: Must safely load the dynamic library, handle missing plugins gracefully, and correctly dispatch method calls to the loaded plugin.

### Interface Requirements
- `C2ComponentInterface`: The plugin filters must accurately report their supported parameters, especially `controlParams` (parameters set by the client that control the filter) and `affectedParams` (parameters modified by the filter).

## Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding new filters:** Developers should implement a new `C2Component` and register it in their custom `FilterPlugin_V1::getComponentStore()`. The filter needs to accurately report `DESCRIPTOR` to ensure parameters are routed correctly.
- **Modifying Wrapper:** Changes to `FilterWrapper` must consider concurrent access. Most operations within `WrappedDecoder` and `WrappedDecoderInterface` rely on internal mutexes.

### Regression Prevention
- **Invariants:**
  1. The filter chain must preserve `work->input.ordinal` across components.
  2. The `PassingListener` must correctly forward `work` even if a filter modifies the underlying buffer.
  3. `FilterWrapper` must correctly handle the case where `FilterPlugin_V1` returns `false` for `isFilteringEnabled`, seamlessly skipping the filter.
- **Dependencies:** The filter plugin system strongly depends on Codec2 HAL types. Changes to `C2Param` handling or memory layout can break parameter propagation. Ensure `C2Param::Copy` is used when retaining parameters between components.
