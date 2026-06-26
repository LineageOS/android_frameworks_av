# ComponentInterface.md & Configurable.md

## `Configurable` (CachedConfigurable)
### Overview
`CachedConfigurable` bridges `ConfigurableC2Intf` to the AIDL `IConfigurable` interface. It handles querying and configuring C2 parameters, heavily relying on a caching strategy to improve performance across process boundaries.

## 1. System Implementation, Architecture & Behavior

### Configurations
- This component does not have any specific configuration parameters of its own. It acts as a lightweight proxy for configuration, delegating parameter queries and updates to the underlying `C2ComponentInterface` via the `CachedConfigurable` bridge.

### Behavior & Constraints
- **Caching**: Upon `init()`, it retrieves supported parameters from the associated `ParameterCache` (usually owned by `ComponentStore`). This avoids redundantly pinging the underlying C2 component plugin.
- **API Mapping**: Translates AIDL `config()` and `query()` commands into Codec2 `C2ComponentInterface::config_vb` and `query_vb`. Returns highly granular `C2SettingResult` arrays natively translated into AIDL `ConfigResult`.

---

## `ComponentInterface`
### Overview
Wraps a pure `C2ComponentInterface` and surfaces it as an AIDL `IComponentInterface`.

### Behavior & Constraints
- Acts as a lightweight proxy strictly for configuration.
- Instantiates a `CachedConfigurable` explicitly tailored to this interface instance.
- Safely extensible: When updating parameter handling or large buffer interfaces (e.g., `MultiAccessUnitInterface`), ensure that the interface correctly injects these helpers during construction without retaining execution state.
