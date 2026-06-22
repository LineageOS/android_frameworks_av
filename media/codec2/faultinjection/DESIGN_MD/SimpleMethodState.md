# SimpleMethodState

## 1. System Implementation, Architecture & Behavior

### System Interactions
`SimpleMethodState` is a self-contained data class utilized by wrappers (like `C2ComponentWrapper`) to store the configured fault state for a specific method. It interacts exclusively with the class that owns it and the test infrastructure that mutates it via its `Injecter`.

### Component & Class Overviews
- **`SimpleMethodState`**: Stores the execution `Mode` (`EXECUTE`, `NO_OP`, `HANG`) and a boolean flag indicating if the standard return result should be overridden with `mResultOverride`.
- **`SimpleMethodState::Injecter`**: A privileged mutator class. It provides a clean API for test scripts to modify the state (`hang()`, `fail()`) without exposing the raw internal variables.

### Data Flow & Timing
State retrieval is synchronous and extremely fast.
- `getMode()` is called before method execution to determine control flow.
- `overrideResult(c2_status_t*)` is called after execution (or NO_OP) to potentially mutate the final return code.

### State & Lifecycle Management
- **Initialization**: Default constructor sets mode to `EXECUTE`, override flag to `false`, and override result to `C2_OK`.
- **Mutation**: State can only be mutated through the `Injecter`.

### Configurations
- This component does not have any configuration parameters. Fault modes and overrides are mutated dynamically at runtime via the `Injecter` API.

---

## 2. Requirements Mapping

### Class Requirements
- **Determinism**: The class MUST reliably return the configured state.
- **Encapsulation**: Internal state variables (`mMode`, `mOverride`, `mResultOverride`) MUST remain private to prevent arbitrary invalid states.

### Interface Requirements
- `overrideResult` MUST leave the provided pointer unmodified if `mOverride` is false, ensuring the actual execution result is preserved.

---

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **New Modes**: If new failure modes are required (e.g., `DELAY` for simulating slow processing), add them to the `Mode` enum and update `WrapSimpleMethod` in `C2ComponentWrapper.cpp` to handle the new mode appropriately.
- **Thread Safety**: The current implementation is NOT thread-safe. If faults are to be injected asynchronously while a component is actively processing data across multiple threads, the internal variables (`mMode`, `mOverride`, `mResultOverride`) should be converted to `std::atomic` types to prevent data races.

### Regression Prevention
- **Default State**: Do not change the default constructor values. Any deviation from `EXECUTE` / `false` will cause the entire framework to fail by default when the wrapper is used.
