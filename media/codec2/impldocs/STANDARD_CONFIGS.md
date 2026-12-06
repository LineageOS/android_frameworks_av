# Standard Configurations & Codec2 Vocabularies

While Codec2's parameter framework (`C2Param`) allows drivers to declare any custom parameters they need, the Android platform requires a standardized vocabulary to ensure applications work consistently across all OEM hardware.

These standard definitions live in `frameworks/av/media/codec2/core/include/C2Config.h`.

---

## 1. The Standard Index Ranges

Codec2 defines strict ranges for parameter IDs to prevent collisions between standard platform properties and custom vendor extensions:
*   `0x0000 - 0x7FFF`: Standard Android framework parameters (defined in `C2Config.h`).
*   `0x8000 - 0xFFFF`: Vendor-specific extensions (driver-defined).

---

## 2. Key Standard Vocabularies

### A. Profiles and Levels (`C2StreamProfileLevelInfo`)
Instead of legacy OMX enums, Codec2 uses standardized bitfields for codec profiles (e.g. AVC Main, HEVC Main 10, AV1 Main) and levels:
*   The `C2Config.h` header maps standard ISO/IEC codec specifications to structured `C2Config::profile_t` and `C2Config::level_t` values.

### B. Color Spaces and Dataspaces (`C2StreamColorAspectsInfo`)
Android's graphic stack uses `android_dataspace_t` to define color spaces (SDR, HDR10, HLG). Codec2 translates these into **Color Aspects**:
*   **Range**: Full vs. Limited.
*   **Primaries**: BT.709, BT.2020, etc.
*   **Transfer Characteristics**: SDR, ST 2084 (PQ), HLG.
*   **Matrix Coefficients**: BT.709, BT.2020.
*   The `ColorUtils` helper library translates framework dataspaces down to these driver-level `C2StreamColorAspectsInfo` parameters.

### C. Bitrate Control Modes (`C2StreamBitrateInfo` & `C2Config::bitrate_mode_t`)
Defines target encoding bitrate and the **Bitrate Control Mode**:
*   **CQ (Constant Quality)**: Ignores bitrate constraints to maintain constant visual quality (e.g., JPEG/HEIC image encoders).
*   **VBR (Variable Bitrate)**: Fluctuates bitrate based on spatial/temporal frame complexity.
*   **CBR (Constant Bitrate)**: Forces strict bitrate ceilings for live streaming protocols.
*   **CBR_FD (Constant Bitrate with Frame Dropping)**: Drops input frames if network bandwidth drops severely.

### D. Operating Rate & Low-Latency Toggles (`C2IntfOperatingRateTuning` & `C2StreamLowLatencyModeInfo`)
*   **Operating Rate**: Configures processing frequency (in frames per second) for high-speed encoding/decoding (e.g. 120fps/240fps slow-motion video).
*   **Low-Latency Mode**: Disables internal reordering caches (B-frames) to minimize end-to-end latency for real-time video communications (WebRTC/VoIP).

### E. HDR Static & Dynamic Metadata (`C2StreamHdrStaticInfo` & `C2StreamHdrDynamicMetadataInfo`)
*   **Static Metadata**: Mastering display color primaries (`C2HdrStaticMetadataStruct`), white point, and max/min display luminance.
*   **Dynamic Metadata**: Frame-by-frame ST 2094-40 / HDR10+ metadata blocks (`C2StreamHdrDynamicMetadataInfo::output`) bound dynamically to individual `C2Work` packages.

### F. Temporal Layering / SVC (`C2StreamTemporalLayeringInfo`)
*   Configures Scalable Video Coding (SVC) temporal structure (e.g. 3 temporal layers P0, P1, P2), defining layer counts, bitrates, and frame reference patterns.

---

## 3. Parameter Negotiation & Fallback Rules

The Codec2 API requires drivers to be robust during configuration setup:
1.  **Querying Constraints**: `CCodec` calls `querySupportedValues()` on the component interface.
2.  **Fallback**: If a requested parameter value (e.g. HEVC Level 5.1) exceeds driver hardware capabilities, the component must return `C2_BAD_VALUE` or explicitly clamp the value to the nearest supported aspect (e.g. HEVC Level 4.1) during `config()`, notifying the framework of the fallback without crashing.
