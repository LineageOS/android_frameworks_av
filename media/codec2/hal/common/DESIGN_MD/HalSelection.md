# HalSelection

## System Implementation & Architecture
The `HalSelection` module provides a simple, centralized mechanism to determine the appropriate Hardware Abstraction Layer (HAL) interface (HIDL vs. AIDL) for Codec2 at runtime.

### Configurations
- **`ro.vendor.api_level` (System Property):**
  - **Impact:** Determines the baseline API level of the vendor partition. If the API level is `< 202404` and the `aidl_hal` feature flag is not enabled, the HIDL interface is enforced.
- **`com.android.media.codec.flags.aidl_hal` (Feature Flag):**
  - **Impact:** Allows the use of the AIDL HAL on devices where the vendor API level is `< 202404`. If this flag is false and the API level requirement is not met, it falls back to HIDL.
- **`media.c2.hal.selection` (System Property):**
  - **Impact:** Acts as a debug/override toggle. Setting this to `aidl` or `hidl` forces the selection of the respective HAL interface, overriding the default logic.
- **`debug.stagefright.c2inputsurface` (System Property):**
  - **Impact:** Determines if the AIDL C2 InputSurface interface is enabled. Values `<= 0` disable it.
  - **Dependencies:** This setting only takes effect if the AIDL HAL interface is already selected (via `IsCodec2AidlHalSelected()`).

### Component Overview
Provides two primary global functions:
- `IsCodec2AidlHalSelected()`: Determines if the AIDL C2 HAL should be used over the legacy HIDL interface.
- `IsCodec2AidlInputSurfaceSelected()`: Determines if the AIDL C2 InputSurface interface should be enabled.

### Data Flow & Timing
This module is typically invoked during component discovery and service initialization (e.g., in the HAL service entry points) to branch between instantiating AIDL or HIDL service implementations.

### State & Lifecycle Management
Stateless. Relies entirely on system properties and Android vendor API levels.

## Requirements Mapping
- **System Requirements:** The system needs a smooth rollout mechanism for AIDL.
- **Decision Logic:**
  1. Checks if the vendor API level mandates AIDL (`>= 202404`).
  2. Checks the `com.android.media.codec.flags.aidl_hal` feature flag.
  3. Checks the `media.c2.hal.selection` system property (overrides/debugging).

## Guidelines for Safe Extension
- **Regression Prevention:** When altering the selection logic, ensure that the fallback mechanism to HIDL remains functional for older vendor implementations. Do not break compatibility for mainline module updates running on older device images.
