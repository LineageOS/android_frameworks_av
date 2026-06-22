# ComponentStore.cpp / ComponentStore.h

## Overview
`ComponentStore` provides the AIDL implementation for `IComponentStore`. It functions as a factory and registry for all Codec2 components available in the system.

## 1. System Implementation, Architecture & Behavior

### Configurations
- This component does not define its own configurable parameters. It maintains a `ParameterCache` to optimize querying of globally supported structural descriptors for the underlying Codec2 components, but does not expose HAL-specific configurations.

## Responsibilities & Behavior
- **Component Discovery**: Implements `listComponents` and `getStructDescriptors` to allow clients to discover available codecs and their supported parameter structures.
- **Factory Methods**: Implements `createComponent`, `createInterface`, and `createInputSurface`.
- **Parameter Caching**: Maintains a `ParameterCache` to optimize parameter querying. Validates parameter descriptors globally to prevent redundant validation overhead in individual components.
- **Roster Management**: Tracks all active `Component` instances via `mComponentRoster`. This ensures that the system is aware of active hardware/software codec instances and can monitor them for resource leaks.

## State & Lifecycle Management
- `ComponentStore` is generally a long-lived singleton-like object tied to the HAL service process.
- When `createComponent` is called, it registers the component's birth in `mComponentRoster`.
- Upon component destruction, `Component` notifies the store via `reportComponentDeath()`, allowing the store to prune its roster.

## System Interactions
- Interacts closely with `bufferpool2::IClientManager` for BufferPool integrations.
- Provides `CachedConfigurable` via `getConfigurable` for store-level parameter querying (e.g., querying globally supported structural descriptors).

## Guidelines for Updates
- **Thread Safety**: Updates to `mComponentRoster` and `mStructDescriptors` must be protected by their respective mutexes (`mComponentRosterMutex`, `mStructDescriptorsMutex`).
- **Memory Footprint**: Ensure `mStructDescriptors` does not bloat indefinitely; it dynamically caches descriptors but should gracefully handle unsupported indices by tracking them in `mUnsupportedStructDescriptors`.
