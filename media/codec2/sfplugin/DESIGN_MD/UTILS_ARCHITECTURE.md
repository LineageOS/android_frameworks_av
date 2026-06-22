# sfplugin utils Overview

This directory contains utility functions and mapping classes that bridge the gap between the Android Media Framework (`MediaCodec`, `MediaFormat`) and the Codec 2.0 HAL (`C2Param`, `C2Buffer`).

## 1. System Implementation, Architecture & Behavior
### Configurations
These utility components are stateless helpers and do not maintain or expose unique configuration parameters. They strictly translate configurations defined by the Media Framework into C2 HAL formats.

## Components

*   **[Codec2Mapper](Codec2Mapper.md):** Translates between framework configuration values (bitrates, profiles, levels, color aspects) and C2 parameter constants.
*   **[Codec2BufferUtils](Codec2BufferUtils.md):** Provides helpers for buffer layout analysis, pixel format conversions (e.g., RGB to YUV), and mapping `C2GraphicView` memory to framework `ABuffer` objects.
*   **`Codec2CommonUtils`:** Provides simple system and OS-level version checks (e.g., checking if the device API level is Android T, U, or V) and basic hardware format support verification. It is a stateless helper module.

These utilities are heavily utilized by the core `sfplugin` integration classes (like `CCodec` and `CCodecBufferChannel`) to facilitate smooth data and configuration translation without requiring the core logic to manually map constants.
