# DefaultFilterPlugin

`DefaultFilterPlugin` provides the default implementation for loading and managing the vendor's Codec2 filter plugin dynamic library.

## System Implementation, Architecture & Behavior

### Component Overview
This class dynamically loads a specified shared object (`.so`) file (by default `libcodec2_filter_plugin.so`), resolves the required C-linkage functions, and instantiates the internal `FilterPlugin_V1` interface.

### System Interactions
- `DefaultFilterPlugin` is instantiated with the file path to the plugin library.
- It uses `dlopen` to load the library and `dlsym` to resolve:
  - `GetFilterPluginVersion`
  - `CreateFilterPlugin`
  - `DestroyFilterPlugin`
- It acts as a proxy, forwarding calls like `describe`, `isFilteringEnabled`, and `queryParamsForPreviousComponent` to the instantiated `FilterPlugin_V1`.

### State & Lifecycle Management
- **Initialization:** Upon construction, the dynamic library is loaded. If the library doesn't exist, lacks the required symbols, or returns a version mismatch, `mInit` is set to an error state and the plugin is considered disabled.
- **Teardown:** Upon destruction, `DestroyFilterPlugin` is invoked, and `dlclose` is called to free the loaded library.

### Configurations
- Configurations: This component does not have any configuration parameters.

## Requirements Mapping

### Class Requirements
- **Graceful Degradation:** If the plugin library is missing or malformed, the class must fail silently and safely, leaving `status()` in a non-OK state, effectively bypassing all filtering.
- **Proxy Behavior:** Must strictly forward calls to the underlying plugin without mutating the arguments.

## Guidelines for Safe Extension & Updates

### Extension & Modification
- When adding new versions of the plugin interface (e.g., `FilterPlugin_V2`), this class must be updated to handle multiple version resolutions from `GetFilterPluginVersion()` and cast the returned pointer appropriately.
- **Error Logging:** Avoid excessive logging when the plugin is intentionally absent, as this is standard behavior on devices without custom filters.

### Regression Prevention
- **Invariants:**
  - `dlopen` must use `RTLD_NOW | RTLD_NODELETE` or equivalent safe flags to ensure symbol resolution happens immediately and the library is not prematurely unmapped.
  - `mInit` state must be checked before forwarding any calls to avoid dereferencing a null `mPlugin`.
