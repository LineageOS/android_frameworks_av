# Codec2Client Documentation

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
`Codec2Client` is the core wrapper class for communicating with a Codec2 `IComponentStore` service (available over HIDL, AIDL, or APEX). It abstracts the underlying IPC variations and presents a unified C++ API based on `C2ComponentStore`.

Important nested classes include:
- **`Codec2Client::Configurable`**: Maps to `IConfigurable`. Exposes querying and configuring parameters (`C2Param`).
- **`Codec2Client::Component`**: Maps to `IComponent`. Represents a codec instance capable of processing data.
- **`Codec2Client::Interface`**: Maps to `IComponentInterface`. Provides parameter configuration without the heavy lifting of media processing.
- **`Codec2Client::Listener`**: Client-implemented callback interface mapping to `IComponentListener`.
- **`Codec2Client::InputSurface` & `InputSurfaceConnection`**: Manages the connection between a video encoder and a graphical surface.

### System Interactions
- **Framework Integration**: `CCodec` uses `Codec2Client` to list components (`listComponents`), instantiate them (`createComponent`), and configure them.
- **BufferPool**: Integrates with the `IClientManager` for BufferPools, ensuring buffers can be shared and transferred safely across IPC boundaries.

### Configurations
- This component does not define its own specific configuration parameters. However, it exposes a wide range of Codec2 parameters (`C2Param`) via the `Codec2Client::Configurable` interface, which maps to the underlying `C2ComponentStore`. The impacts and dependencies of these parameters depend entirely on the specific codec service being wrapped.

### State & Lifecycle Management
- **Creation**: Use `Codec2Client::CreateFromService()` to bind to a specific service name, or `CreateFromAllServices()` to aggregate all available stores.
- **Death Handling**: `Codec2Client` caches service names. If the underlying IPC service dies, the framework detects this via death recipients and can attempt to reconnect or gracefully error out.

## 2. Requirements Mapping

### Component & Class Requirements
- Must transparently handle fallback logic. For example, `ForAllServices` attempts an operation across all known stores until it succeeds, robustly routing requests in heterogeneous environments.
- Must cleanly separate Interface configuration from Component execution to allow early capability querying.

### Interface Requirements
- `createComponent()` requires a non-null `Listener`. Callbacks on this listener are invoked from IPC binder threads.
- **Thread Safety**: Implementations of `Codec2Client::Listener` MUST be thread-safe and avoid long blocking operations to prevent starvation in the binder thread pool.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- When a new HAL version is introduced (e.g., HAL V1.3), `Codec2Client` must be updated to store `sp<HidlBase1_3>` and the constructors must be expanded. Add corresponding `getHidlBase1_3()` methods.
- The `createComponent_hidl` / `_aidl` / `_apex` factory functions internally abstract the backend. If adding a new backend, add a new `createComponent_xyz` private method and update the public router.

### Regression Prevention
- **Backward Compatibility**: Codec2 relies heavily on fallbacks. Never remove support for older HAL interfaces (V1.0, V1.1) unless explicitly deprecated system-wide.
- **Memory Leaks**: Ensure that `sp<>` and `shared_ptr<>` are used correctly, especially avoiding circular references between the `Component` and its `Listener`.
