# Codec2 Declarative Parameter Framework (`C2Param`)

This document details the architectural design, memory layouts, Doxygen groupings, and preprocessor macro templates of the **Codec2 Parameter Framework** (`C2Param`). It serves as a comprehensive guide for system engineers and SoC driver developers.

---

## 1. Why Declarative Parameters?

In legacy media frameworks (like OpenMAX/OMX), configurations were managed using massive, monolithic, state-oriented C structs (e.g. `OMX_VIDEO_PARAM_PORTFORMATTYPE`). These structures suffered from several architectural weaknesses:
*   **Struct Size/Version Mismatches:** Passing structs over Binder was highly brittle; minor changes in padding, alignment, or structure members between the platform and vendor library compiled binaries crashed the process.
*   **Poor Discovery:** Clients could not query which specific sub-properties were supported without attempting a full configuration transaction and checking for generic failures.

Codec2 resolves this by utilizing a **Declarative Parameter Framework**:
*   All parameters are independent, self-describing, memory-safe, and fine-grained structures (`C2Param`).
*   Instead of nested get/set function pipelines, clients submit a simple transaction list of dynamic parameter descriptors. The framework inspects, updates, or rejects them atomically.

---

## 2. Parameter Header & Memory Layout

Every parameter struct inherits from the base class `C2Param` and starts with standard header descriptors:

```text
+-------------------------------------------------------------+
|                       C2Param Binary Layout                 |
+-------------------------------------------------------------+
| Offset (Bytes) | Field Description                          |
+----------------+--------------------------------------------+
| 0 - 3 (32-bit) | uint32_t size                              |
|                |   - Lower 24 bits: Total size of struct    |
|                |   - Upper 8 bits: Reserved flags           |
+----------------+--------------------------------------------+
| 4 - 7 (32-bit) | uint32_t index (Parameter Identifier)      |
|                |   - Core Index Code (24 bits)              |
|                |   - Scope Specifier (2 bits)               |
|                |   - Port/Stream Indices (6 bits)           |
+----------------+--------------------------------------------+
| 8+             | Structure Body (Payload Fields)            |
|                |   - e.g., int32_t width, int32_t height    |
+-------------------------------------------------------------+
```

### A. Parameter Scopes:
The index identifies where the parameter applies:
*   **Global (`C2Param::Index::DIR_GLOBAL`)**: Applies system-wide to the component (e.g. secure playbacks or pipeline latency settings).
*   **Port (`C2Param::Index::DIR_INPUT` or `DIR_OUTPUT`)**: Applies to the input or output channel boundaries (e.g. dynamic MIME configuration).
*   **Stream (`C2StreamParam`)**: Maps to a specific sub-channel stream coordinate (e.g. multiple audio layers, input bitstream resolution tracks).

### B. Parameter Kinds (Types):
Parameters are further divided by their specific "Kind":
*   **`SETTING`**: Required configurations to make the codec work correctly (e.g., video resolution, audio sample rate).
*   **`TUNING`**: Optional configurations to hint or tweak codec behavior (e.g., target bitrate, complexity hints).
*   **`INFO`**: Read-only information or metadata output by the codec (e.g., actual output delay, encoded frame stats).
*   **`STRUCT`**: A structural layout definition (not instantiated directly as a property).

### C. Common Critical Configurations:
Configurations in Codec2 are implemented as templated C++ structs in `C2Config.h`. Here are some of the most critical configurations used during codec initialization and processing:

**General / Global:**
*   `C2ComponentDomainInfo`: Describes what the component does (e.g., Video Decoder, Audio Encoder).
*   `C2PortBlockPoolsTuning`: Configures the memory allocators (BlockPools) that the codec should use to grab memory for input or output buffers.
*   `C2PortRequestedDelayTuning`: Configures the maximum number of frames the codec is allowed to hold internally before outputting.

**Video Specific:**
*   `C2StreamPictureSizeInfo`: Defines the width and height of the video frame.
*   `C2StreamPixelFormatInfo`: Defines the raw color format of the video (e.g., YUV420, RGB).
*   `C2StreamProfileLevelInfo`: Specifies the codec profile and level (e.g., H.264 Main Profile, Level 4.1).
*   `C2StreamColorAspectsInfo`: Defines the color space, transfer function, and color primaries (crucial for HDR playback).
*   `C2StreamBitrateInfo` / `C2StreamBitrateModeTuning`: Sets the target bitrate and the control mode (CBR, VBR) for video encoders.

**Audio Specific:**
*   `C2StreamSampleRateInfo`: The sampling frequency of the audio (e.g., 44100Hz, 48000Hz).
*   `C2StreamChannelCountInfo`: The number of audio channels (e.g., 2 for stereo, 6 for 5.1 surround).
*   `C2StreamAacFormatInfo`: Specific configurations for AAC encoding/decoding, such as the AAC packaging (e.g., raw or ADTS).

---

## 3. De-Obfuscating the Preprocessor Template Engine

To enforce type safety and memory layouts while keeping source code compact, Codec2 uses a heavy, template-driven C-preprocessor engine defined in `C2Param.h` and `C2ParamDef.h`.

### Key Preprocessor Macros:
1.  **`C2PARAM_SIMPLE_STRUCT(Type)`**: Declares a standard helper struct containing type mapping information.
2.  **`DEFINE_CAST_METHODS(Type)`**: Implements static type safety helper casts (converting flat `C2Param` base pointers back to target classes securely).
3.  **`C2FIELD(Member, Name)`**: Registers raw structures fields for dynamic reflection.

### Step-by-Step Macro Expansion Example:
Let's see what happens under the hood when a driver developer declares a basic stream profile parameter:

#### Original Declarative Code:
```cpp
struct C2StreamProfileLevelInfo : public C2StreamParam<C2Info, C2ProfileLevelStruct> {
    C2StreamProfileLevelInfo(
            bool input, uint32_t stream, C2Config::profile_t profile = PROFILE_UNUSED, C2Config::level_t level = LEVEL_UNUSED)
        : C2StreamParam(input, stream, {profile, level}) {}

    C2PARAM_SIMPLE_STRUCT(C2StreamProfileLevelInfo)
    C2FIELD(profile, "profile")
    C2FIELD(level, "level")
};
```

#### Compiled Expansion (Simplified Representation):
```cpp
struct C2StreamProfileLevelInfo : public C2StreamParam<C2Info, C2ProfileLevelStruct> {
    // 1. Base class constructor sets header sizes and calculated stream indexes:
    C2StreamProfileLevelInfo(bool input, uint32_t stream, C2Config::profile_t profile, C2Config::level_t level)
        : C2StreamParam(sizeof(C2StreamProfileLevelInfo),
                        C2Param::Index::MakeStreamIndex(input, stream, KParamIndexProfileLevel),
                        {profile, level}) {}

    // 2. C2PARAM_SIMPLE_STRUCT expands to:
    static const C2Param::Index::ParamIndex index = KParamIndexProfileLevel;
    static C2StreamProfileLevelInfo* From(C2Param *param) {
        if (param && param->size() >= sizeof(C2StreamProfileLevelInfo) && param->index() == index) {
            return static_cast<C2StreamProfileLevelInfo*>(param);
        }
        return nullptr;
    }

    // 3. C2FIELD registers dynamic descriptors used by the Reflector:
    static void _DescribeFields(C2StructDescriptor *desc) {
        desc->addField(C2FieldDescriptor(offsetof(C2ProfileLevelStruct, profile), sizeof(profile), "profile"));
        desc->addField(C2FieldDescriptor(offsetof(C2ProfileLevelStruct, level), sizeof(level), "level"));
    }
};
```

---

## 4. Aspects & Dynamic Property Constraints

Codec2 uses specialized template structures called **Aspects** to declare and enforce strict data boundaries (e.g. valid width step bounds, valid framerate lists):

*   **`C2LinearRangeAspect` / `C2PlanarCapacityAspect`**: Expose protective constructor methods to let components validate constraints at allocation time.
*   **`C2FieldSupportedValues`**: Declares allowed dynamic bounds:
    *   *Ranges:* Valid numeric steps (e.g., `width` must be between `16` and `4096` in steps of `2`).
    *   *Value Lists:* Explicit choices (e.g., `format` can only be `HAL_PIXEL_FORMAT_YV12` or `HAL_PIXEL_FORMAT_YCBCR_420_888`).

---

## 5. Reflection & The Runtime Reflector (`C2ParamReflector`)

Because parameters are type-safe structures, normal system services cannot parse their fields without static code imports. To bypass this, Codec2 implements a dynamic **Reflection Engine**:

*   **`C2FieldDescriptor`**: Identifies a specific variable field (its memory offset, byte size, standard type, and name string).
*   **`C2StructDescriptor`**: Groups all field descriptors of a parameter structure together, acting as a dynamic layout guide.
*   **`C2ParamReflector`**: An abstract platform interface that component drivers implement. The platform queries this reflector over the binder to inspect dynamic parameter layouts, auto-serialize formats, and perform runtime validation without needing to compile the target driver headers locally.

---

## 6. Step-by-Step Custom Driver Parameter Guide

If you are developing a new Codec2 vendor component and want to expose a custom parameter (e.g., a dynamic loop-filter mode property):

### Step 1: Define the Inner Data Struct
Create a standard flat structure containing raw fields, and define its unique target parameter index key:
```cpp
struct C2VendorLoopFilterStruct {
    uint32_t filterMode;
    int32_t filterStrength;

    // Define field descriptors
    DEFINE_AND_EXPORT_C2STRUCT(VendorLoopFilter)
};
```

### Step 2: Declare the Parameter Wrapper Class
Decide on the scope (e.g., input stream-specific config) and wrap it:
```cpp
typedef C2StreamParam<C2Config, C2VendorLoopFilterStruct, kParamIndexVendorLoopFilter> C2StreamVendorLoopFilterInfo;
```

### Step 3: Implement the Field Descriptions
In your source `.cpp` file, describe how the fields are mapped so the Reflector parses them cleanly:
```cpp
DESCRIBE_C2STRUCT(VendorLoopFilter) {
    C2FIELD(filterMode, "mode")
    C2FIELD(filterStrength, "strength")
}
```

### Step 4: Register in your Component Interface
Inside your `C2ComponentInterface` constructor, support the parameter by adding it to the query and configuration lists:
```cpp
addParameter(
    DefineParam(mLoopFilterInfo, "vendor.loop-filter")
    .withDefault(new C2StreamVendorLoopFilterInfo(true, 0u, 1u, 0)) // Input stream 0, mode 1, strength 0
    .withFields({
        C2F(mLoopFilterInfo, filterMode).oneOf({1u, 2u, 3u}), // Supported modes
        C2F(mLoopFilterInfo, filterStrength).inRange(-10, 10)  // Strengths bounds
    })
    .withSetter(Setter<C2StreamVendorLoopFilterInfo>::Strict)
    .calculate()
);
```
With these four steps, the framework will automatically parse, validate, reflect, and route your custom configuration payload securely across Binder boundaries!
