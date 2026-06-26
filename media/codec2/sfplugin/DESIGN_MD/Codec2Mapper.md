# Codec2Mapper Implementation Details

## Overview
`Codec2Mapper` is a utility class that handles the bi-directional mapping between Codec 2.0 (C2) values and standard Android Framework (`MediaCodec`/`MediaFormat`/`ColorAspects`) values. It is essential for translating framework requests into parameters that the C2 HAL can understand, and translating C2 HAL responses back into framework-compatible formats.

## 1. System Implementation, Architecture & Behavior
### Configurations
`Codec2Mapper` behavior is entirely dependent on the input parameters it receives (such as `mediaType` for profile/level mapping). It is not affected by external class-level configurations or system properties directly.

## System Interaction
This class primarily interacts with:
*   **MediaCodec / ACodec / CCodec:** Used to translate configured parameters (like bitrates, picture types, color aspects) from standard `MediaFormat` keys into the corresponding `C2Param` configurations.
*   **Codec 2.0 Plugins:** Serves as the canonical source of truth for converting C2 enums (e.g., `C2Color::range_t`, `C2Config::picture_type_t`) to framework values.

## State Management
`Codec2Mapper` is completely stateless. All methods are static utility functions. It does not maintain any internal locks, states, or variables. It implements nested `ProfileLevelMapper` classes (e.g., for AVC, HEVC, VP9), which also act functionally to map profile and level definitions based on the requested media type.

## Life Cycle
Because it is a stateless utility class, `Codec2Mapper` does not have an explicit lifecycle.
*   **Initialization / Tearing Down:** None required. The functions are static.
*   **Interfaces:** Callers invoke static `map()` functions to convert configurations (e.g., `Codec2Mapper::map(C2Config::bitrate_mode_t, int32_t*)`). These functions return a boolean `true` if the mapping is supported and successful, and `false` if the mapping cannot be resolved.
