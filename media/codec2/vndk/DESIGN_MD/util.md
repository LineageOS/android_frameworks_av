# Codec2 Utility Classes Documentation

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
The `util` directory contains critical template metaprogramming and reflection structures used to define and manage Codec2 parameters.
- **`C2InterfaceHelper` / `C2ReflectorHelper`**: The backbone of Codec2's dynamic configuration system. They allow components to define standard and custom parameters (e.g., bitrates, profiles, levels) in a strongly-typed manner, while automatically generating the reflection metadata required by the Android framework.
- **`C2InterfaceUtils`**: Houses helpers like `C2SupportedRange`, `C2SupportedFlags`, and `C2SupportedValueSet` that dictate the valid boundaries and enumerations for any given parameter.
- **`C2ParamUtils`**: General utility functions for parsing and manipulating raw `C2Param` memory structures.

### System Interactions & Data Flow
When a Codec2 component is queried for its configuration, the framework invokes the component's `C2ComponentInterface`.
Instead of manually writing parsing logic, components delegate this to `C2InterfaceHelper`. The helper matches incoming parameter IDs against its registered structs, unpacks the data, checks it against the declared `C2SupportedRange`, and applies the values to the internal state if valid.

### State & Lifecycle Management
- **Static Reflection**: Parameter structures (structs deriving from `C2Param`) are registered during the component's `C2InterfaceHelper` initialization phase. This registration constructs a static map of parameter IDs to their field layouts and validation rules.
- **Dynamic State**: The helper maintains a thread-safe copy of the component's current configuration. When `config()` is called, the helper validates and updates this state atomically.

### Configurations
- This component currently does not expose any specific configuration parameters.

---

## 2. Requirements Mapping

### Class Requirements
- **`C2InterfaceHelper`**: Must safely parse dynamically sized arrays (e.g., `C2InfoBuffer`) and reject malformed parameter blobs without crashing.
- **`C2SupportedRange`**: Must correctly identify out-of-bounds configurations and assist the helper in "clamping" values if the parameter is configured as strictly continuous but clampable.

### Interface Requirements
- `config()`: Must return a detailed list of `C2SettingResult` objects describing exactly which fields failed validation and why (e.g., `C2SettingResult::BAD_VALUE` vs `C2SettingResult::CONFLICT`).
- `querySupportedValues()`: Must accurately report the exact ranges, strides, and enum flags so that the `MediaCodec` framework can translate them into Java-level `MediaFormat` capabilities.

---

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- **Adding New Parameters**: AI agents and developers should use the `DEFINE_AND_MUTATE` or `C2_DEFINE_AND_MUTATE` macros rather than manually creating parameter descriptors. This ensures that the generated reflection data maps perfectly to the struct layout.
- **Modifying Validation**: To add a new type of constraint, extend `C2FieldSupportedValuesHelper`.

### Regression Prevention
- **Memory Layout Stability**: The reflection system heavily depends on the byte-exact memory layout of `C2Param` structures. **Never** add virtual methods to classes inheriting from `C2Param`. **Never** reorder fields in existing standard parameters, as this will break ABI compatibility with older vendor blobs.
- **Thread Safety**: The `C2InterfaceHelper` uses internal mutexes. Do not introduce callbacks from within the helper back into the component, as this is a common source of deadlocks.
