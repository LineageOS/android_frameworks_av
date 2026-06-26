# C2ComponentWrapper

## 1. System Implementation, Architecture & Behavior

### System Interactions
`C2ComponentWrapper` acts as an intermediary between the Codec2 framework and a concrete `C2Component` implementation. It intercepts method calls directed at the component and intercepts callbacks directed at the `C2Component::Listener`. It uses `SimpleMethodState` to determine if a specific method call should be executed normally, skipped, or hung.

### Component & Class Overviews
- **`C2ComponentWrapper`**: A proxy class inheriting from `C2Component`. It holds a shared pointer to the actual `C2Component` and forwards calls to it.
- **`C2ComponentWrapper::Listener`**: A proxy for `C2Component::Listener`. It forwards `onWorkDone_nb`, `onTripped_nb`, and `onError_nb` callbacks. Currently, it acts as a pure pass-through but provides a hook for future callback fault injection.
- **`C2ComponentWrapper::Injecter`**: A helper class returned by `inject()`. It grants access to internal states (like `mStartState`) to configure faults.

### Data Flow & Timing
When a method is called on the wrapper:
1. For most methods (e.g., `queue_nb`, `flush_sm`), the wrapper directly forwards the call to the underlying component.
2. For intercepted methods (e.g., `start()`), the wrapper consults its internal `SimpleMethodState` (`mStartState`).
3. If the mode is `EXECUTE`, the underlying method is called. If `NO_OP`, it is skipped. If `HANG`, the thread is indefinitely blocked using an infinite loop with `sleep_for`.
4. The return value is then optionally overridden based on the `SimpleMethodState`.

### State & Lifecycle Management
- **Initialization**: Created with a `std::shared_ptr<C2Component>`. The internal `SimpleMethodState` (`mStartState`) is default-initialized to normal execution.
- **Lifecycle**: The wrapper keeps the real `C2Component` alive as long as the wrapper itself exists.

### Configurations
- This component does not have any configuration parameters. All fault injection states are configured dynamically at runtime via the `Injecter` API.

---

## 2. Requirements Mapping

### Class Requirements
- **Proxy Behavior**: `C2ComponentWrapper` MUST implement all virtual methods of `C2Component`.
- **Callback Handling**: `setListener_vb` MUST wrap the provided listener in a `C2ComponentWrapper::Listener` before passing it to the underlying component to ensure callbacks can be tracked or intercepted.
- **Fault configuration**: MUST expose a safe mechanism (`inject()`) to configure internal faults without polluting the standard `C2Component` public API.

### Interface Requirements
- Methods ending in `_nb` (non-blocking) MUST NOT block, unless a `HANG` fault is explicitly injected for testing purposes.
- Returns MUST be valid `c2_status_t` values.

---

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Intercepting Callbacks**: To inject faults into callbacks (e.g., dropping work items in `onWorkDone_nb`), modify `C2ComponentWrapper::Listener`. You may need to pass a reference to a new state object from the wrapper to the listener upon creation.
- **Intercepting Complex Methods**: The current `WrapSimpleMethod` helper works well for methods returning `c2_status_t` and taking no arguments. For methods with arguments or different return types, new wrapper helpers must be implemented.

### Regression Prevention
- **Avoid Double-Free**: Ensure that the `std::shared_ptr` semantics are respected so the wrapped component is not deleted prematurely.
- **Memory Leaks**: `C2ComponentWrapper::Listener` stores a shared pointer to the original listener. Be cautious of cyclic dependencies if the original listener also holds a reference to the wrapper.
