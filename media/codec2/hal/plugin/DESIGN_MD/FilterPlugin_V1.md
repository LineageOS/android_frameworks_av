# FilterPlugin_V1

`FilterPlugin_V1` is the core abstract interface that vendor plugins must implement to inject custom Codec2 filters.

## System Implementation, Architecture & Behavior

### Architecture Overview
This interface defines the contract between the Android Codec2 HAL framework and vendor-supplied filter libraries. Vendors compile a shared library (usually `libcodec2_filter_plugin.so`) that exports C-linkage functions (`CreateFilterPlugin`, `DestroyFilterPlugin`, `GetFilterPluginVersion`) to manage the lifecycle of an object implementing `FilterPlugin_V1`.

### System Interactions
- **Framework Initialization:** The framework uses the exported C functions to instantiate the `FilterPlugin_V1` object.
- **Component Discovery:** The framework calls `getComponentStore()` to retrieve a custom `C2ComponentStore` containing the available filter components.
- **Filtering Logic:** When configuring a component chain, the framework calls `describe()`, `isFilteringEnabled()`, and `queryParamsForPreviousComponent()` to determine if a filter should be inserted and what configuration it requires.

### State & Lifecycle Management
The lifecycle of `FilterPlugin_V1` is tied to the loading and unloading of the vendor shared library.
- **Setup:** Created via `CreateFilterPlugin()`.
- **Teardown:** Destroyed via `DestroyFilterPlugin()`. The implementer must ensure all allocated resources (including the component store) are safely released.

### Configurations
- Configurations: This interface does not define any configuration parameters itself.

## Requirements Mapping

### Interface Requirements
- `getComponentStore()`: Must return a valid `C2ComponentStore` that provides the filter components.
- `describe(C2String name, Descriptor *desc)`: Must populate the `Descriptor` structure for a given filter component name. The descriptor defines `controlParams` (parameters set by the client that affect the filter) and `affectedParams` (parameters the filter modifies).
- `isFilteringEnabled(const std::shared_ptr<C2ComponentInterface> &intf)`: Must return `true` if the filter will perform an operation based on the current configuration of the provided interface, or `false` if it is a no-op.
- `queryParamsForPreviousComponent(...)`: Queries parameters the filter requires from the upstream component (e.g., specific pixel formats or usage flags).

## Guidelines for Safe Extension & Updates

### Extension & Modification
- When adding new versioned interfaces (e.g., `FilterPlugin_V2`), ensure backward compatibility or strict version checking in the `GetFilterPluginVersion` C function.
- `controlParams` and `affectedParams` lists must be exhaustive. If a filter relies on a parameter not listed in `controlParams`, the `FilterWrapper` will not properly route configuration updates to the filter.

### Regression Prevention
- **Invariants:** Implementations of `isFilteringEnabled` must be thread-safe and side-effect free, as they may be called multiple times during configuration.
