# Standard Configurations & Codec2 Vocabularies

While Codec2's parameter framework (`C2Param`) allows drivers to declare any custom parameters they need, the Android platform requires a standardized vocabulary to ensure apps work consistently across all OEM hardware.

These standard definitions live primarily in `C2Config.h`.

---

## 1. The Standard Index Ranges

Codec2 defines strict ranges for parameter IDs to prevent collisions between standard platform properties and custom vendor extensions:
*   `0x0000 - 0x7FFF`: Standard Android framework parameters (defined in `C2Config.h`).
*   `0x8000 - 0xFFFF`: Vendor-specific extensions (driver-defined).

---

## 2. Key Standard Vocabularies

### A. Profiles and Levels (`C2StreamProfileLevelInfo`)
Instead of legacy OMX enums, Codec2 uses standardized bitfields for codec profiles (e.g., AVC Main, HEVC Main 10) and levels.
*   The `C2Config.h` header maps standard ISO/IEC codec specifications to structured `C2Profile` and `C2Level` values.

### B. Color Spaces and Dataspaces (`C2StreamColorAspectsInfo`)
Android's graphic stack uses `android_dataspace_t` to define color spaces (SDR, HDR10, HLG). Codec2 translates these into **Color Aspects**:
*   **Range**: Full vs. Limited.
*   **Primaries**: BT.709, BT.2020, etc.
*   **Transfer Characteristics**: SDR, ST 2084 (PQ), HLG.
*   **Matrix Coefficients**: BT.709, BT.2020.
The `ColorUtils` library safely translates framework dataspaces down to these driver-level `C2StreamColorAspectsInfo` parameters.

### C. Bitrate Control (`C2StreamBitrateInfo`)
Defines the target encoding bitrate and the **Bitrate Mode**:
*   **CQ (Constant Quality)**: Drops constraints on exact bitrate to maintain a target visual quality score.
*   **VBR (Variable Bitrate)**: Allows bitrate to fluctuate based on scene complexity.
*   **CBR (Constant Bitrate)**: Forces strict bitrate limits, typically used for live streaming.

---

## 3. Parameter Negotiation

The Codec2 API requires drivers to be robust. If a client requests an unsupported standard parameter (e.g., demanding Level 5.1 on a chip that only supports 4.1):
1.  **Querying Constraints**: `CCodec` queries `querySupportedValues()` on the interface.
2.  **Fallback**: If the value is unsupported, the component must not crash. It must return `C2_BAD_VALUE` or explicitly clamp the value to the nearest supported aspect (e.g., dropping to Level 4.1) during the `config()` call, alerting the framework of the fallback.
