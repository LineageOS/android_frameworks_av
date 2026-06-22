# SimpleC2Interface

## 1. System Implementation, Architecture & Behavior

### Component & Class Overviews
The `SimpleC2Interface` template acts as a bridge between the standard `C2ComponentInterface` and an internal interface implementation (typically deriving from `C2InterfaceHelper`). Its primary role is to delegate all `C2ComponentInterface` API calls—such as parameter querying, configuration, and feature capability discovery—to the provided implementation object.

It also contains the `SimpleC2Interface<void>::BaseParams` structural helper, which pre-populates all necessary default `C2Param` configurations (allocators, pool IDs, input/output media types, latencies) required by all compliant Codec2 components.

### System Interactions
During component instantiation, a specific interface implementation (e.g., `MyCodecInterface`) is wrapped by `SimpleC2Interface<MyCodecInterface>`, which is then passed to `SimpleC2Component`. The media framework interacts directly with `SimpleC2Interface` to configure the component (via `config_vb`) and read back supported configurations (via `querySupportedValues_vb`).

### State & Lifecycle Management
`SimpleC2Interface` itself is largely stateless. It holds a constant reference to its `C2String` name, its `c2_node_id_t`, and the underlying `std::shared_ptr<T> mImpl`. Lifecycle management and state modifications are delegated entirely to the `mImpl` object, which utilizes the reflector mechanism to mutate properties.

### Configurations
`SimpleC2Interface<void>::BaseParams` automatically populates the following essential Codec2 configuration parameters and dependencies:
- **`C2_PARAMKEY_API_FEATURES`**: Defines supported API features (reflection, values, dependencies, etc.). Impacts how the framework discovers component capabilities.
- **`C2_PARAMKEY_COMPONENT_NAME`, `C2_PARAMKEY_COMPONENT_ALIASES`, `C2_PARAMKEY_COMPONENT_KIND`, `C2_PARAMKEY_COMPONENT_DOMAIN`**: Identifies the component type and role.
- **`C2_PARAMKEY_INPUT_STREAM_COUNT`, `C2_PARAMKEY_OUTPUT_STREAM_COUNT`**: Fixed to 1 for simple interfaces.
- **`C2_PARAMKEY_INPUT_STREAM_BUFFER_TYPE`, `C2_PARAMKEY_OUTPUT_STREAM_BUFFER_TYPE`, `C2_PARAMKEY_INPUT_MEDIA_TYPE`, `C2_PARAMKEY_OUTPUT_MEDIA_TYPE`**: Configures the buffer data types (e.g., Graphic, Linear) and media types based on the component domain.
- **`C2_PARAMKEY_INPUT_ALLOCATORS`, `C2_PARAMKEY_OUTPUT_ALLOCATORS`**: Defines the allocator IDs used for fetching input and output blocks. Depends on the component domain and whether it is an encoder or decoder.
- **`C2_PARAMKEY_OUTPUT_BLOCK_POOLS`**: Specifies the block pools used for output buffer allocation.
- **Optional Latency & Tuning Params**: Utility methods (`noInputLatency()`, `noTimeStretch()`, `noPrivateBuffers()`, etc.) can inject constant zero-delay or zero-count parameters (e.g., `C2_PARAMKEY_INPUT_DELAY`, `C2_PARAMKEY_TIME_STRETCH`) to explicitly disable certain complex behaviors, impacting how the framework schedules work and allocates resources.

## 2. Requirements Mapping

### Component & Class Requirements
- Must implement the `C2ComponentInterface` strictly according to Codec2 API contracts.
- Must ensure that calls to `query_vb`, `config_vb`, `querySupportedParams_nb`, and `querySupportedValues_vb` are properly forwarded and safely handled by the underlying implementation.

### Interface Requirements
- `BaseParams`: Implementations MUST initialize with `BaseParams` to automatically register baseline Codec2 parameters. This guarantees the component exposes basic required configurations (like `C2_PARAMKEY_API_FEATURES`, `C2_PARAMKEY_COMPONENT_NAME`, `C2_PARAMKEY_INPUT_STREAM_COUNT`) without requiring manual setup for every codec.
- Optional Tuning: Provides utility methods (e.g., `noInputLatency()`, `noTimeStretch()`) to easily flag that a codec lacks specific latencies or features, automatically adding the corresponding constant zero-delay `C2Param` parameters.

## 3. Guidelines for Safe Extension & Updates

### Extension & Modification
- Developers implementing a new codec interface should inherit their implementation from `C2InterfaceHelper`.
- When constructing the codec, instantiate the implementation and wrap it in a `SimpleInterface<MyCodecInterface>`.
- Use the `no*` modifier methods (like `noInputLatency()`) in the interface constructor to explicitly declare unsupported complex tuning behaviors.

### Regression Prevention
- Changes to `BaseParams` affect all `SimpleC2Component`-derived codecs across the system. Exercise extreme caution when adding, removing, or modifying default parameter dependencies, field setters, or access attributes within `BaseParams`.
- Maintain the strict separation between the synchronous interface wrapper and the asynchronous execution logic located in `SimpleC2Component`.
