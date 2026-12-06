# Codec2 Fault Injection Framework

## Overview
The `faultinjection` directory provides a set of classes to wrap Codec2 components and simulate errors via fault injection. This infrastructure allows testing how the Android media framework handles various error situations without requiring actual hardware or software codec component failures. The module compiles into the `libcodec2_component_wrapper` shared library.

---

## 1. System Implementation, Architecture & Behavior

### System Interactions
The fault injection framework acts as a proxy between the Codec2 framework and the actual `C2Component` implementations. It intercepts method calls and callbacks. Depending on its configured state (injected via an `Injecter`), the wrapper decides whether to pass the call through to the real component, skip execution, simulate a hang, or return a predefined error code.

### Component & Class Overviews
- **`C2ComponentWrapper`**: A proxy class that inherits from `C2Component`. It wraps an actual `C2Component` and intercepts its API calls. Currently, it supports intercepting the `start()` method.
- **`SimpleMethodState`**: A state container that dictates how a specific method should behave (e.g., normal execution, no operation, or hang) and whether it should return a forged result.
- **`Injecter` Classes**: Both `C2ComponentWrapper` and `SimpleMethodState` provide nested `Injecter` classes. These are used by testing infrastructure to dynamically inject faults into the wrapper's internal state.

### Data Flow & Timing
Data and control flow typically pass directly through the wrapper to the underlying component. However, when a fault is injected, the wrapper interrupts this flow.

```mermaid
sequenceDiagram
    participant Framework
    participant Wrapper as C2ComponentWrapper
    participant State as SimpleMethodState
    participant Component as C2Component (Real)

    Note over Framework, Component: Normal Execution
    Framework->>Wrapper: start()
    Wrapper->>State: getMode()
    State-->>Wrapper: EXECUTE
    Wrapper->>Component: start()
    Component-->>Wrapper: C2_OK
    Wrapper->>State: overrideResult()
    State-->>Wrapper: false (no override)
    Wrapper-->>Framework: C2_OK

    Note over Framework, Component: Fault Injected (Simulate Failure)
    Test->>Wrapper: inject().start().fail(C2_CORRUPTED, false)
    Framework->>Wrapper: start()
    Wrapper->>State: getMode()
    State-->>Wrapper: NO_OP
    Wrapper->>State: overrideResult()
    State-->>Wrapper: true (returns C2_CORRUPTED)
    Wrapper-->>Framework: C2_CORRUPTED
```

### State & Lifecycle Management
- **Initialization**: The framework is initialized by creating a `C2ComponentWrapper` with a `std::shared_ptr` to a real `C2Component`. By default, no faults are active.
- **State**: Stateful information regarding faults is maintained within `SimpleMethodState` instances stored inside the wrapper.
- **Teardown**: The wrapper cleans up automatically when all references (including the framework's) are released. The real component's lifecycle is tied to the wrapper's reference to it.

### Configurations
- The fault injection framework does not utilize static configuration parameters or properties. Fault injection states are programmed entirely at runtime by test code via the `Injecter` interfaces.

---

## 2. Requirements Mapping

### System Requirements
- **Transparent Proxying**: The fault injection framework MUST be completely transparent to the caller when no faults are injected.
- **Dynamic Fault Injection**: The system MUST allow test code to dynamically alter the behavior of specific method calls (e.g., induce hangs or specific error codes).

### Component & Class Requirements
- **`C2ComponentWrapper`**: MUST faithfully implement the `C2Component` interface and forward all non-injected calls to the wrapped component.
- **`SimpleMethodState`**: MUST reliably store and report the intended execution mode and overridden return results.

### Interface Requirements
- The wrappers MUST adhere to the standard Codec2 interface contracts (e.g., non-blocking calls must remain non-blocking unless a `HANG` fault is explicitly injected).
- Error overriding MUST return valid `c2_status_t` codes.

---

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding New Interception Points**: To inject faults into other methods (e.g., `queue_nb`, `flush_sm`), add a new `SimpleMethodState` member to `C2ComponentWrapper`. Wrap the underlying method call using `WrapSimpleMethod` (or a similar helper for complex signatures) and expose the new state via `C2ComponentWrapper::Injecter`.
- **Thread Safety**: Currently, state modifications via `Injecter` are not explicitly synchronized. If tests inject faults from a different thread than the component's execution thread while the component is running, consider adding atomic operations or mutexes to `SimpleMethodState` to prevent race conditions.

### Regression Prevention
- **Invariants**: The default state of any new method wrapper MUST be `EXECUTE` with no result override.
- **Performance**: Ensure that the overhead of checking for faults (e.g., reading `SimpleMethodState`) remains minimal, as Codec2 methods like `queue_nb` are on the hot path.
- **API Compatibility**: Any changes to `C2ComponentWrapper` must strictly maintain binary and source compatibility with `C2Component`.
