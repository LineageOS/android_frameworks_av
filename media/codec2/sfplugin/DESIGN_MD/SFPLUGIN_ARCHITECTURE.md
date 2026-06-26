# Codec2 sfplugin Implementation Overview

This directory (`frameworks/av/media/codec2/sfplugin`) contains the "StageFright Plugin" (sfplugin) integration layer. It is the primary bridge that connects the public Android Media Framework APIs (`MediaCodec`, `MediaFormat`, `MediaCodecList`) to the internal Codec 2.0 Hardware Abstraction Layer (HAL).

## Documentation Suite

## 1. System Implementation, Architecture & Behavior
### Configurations
For specific configuration parameters, their impacts, and dependencies, please refer to the individual component documents. `CCodecConfig` is the primary module responsible for translating and mapping the exhaustive list of configuration parameters in this directory.

### 1. The Big Picture
*   **[High-Level Design Guide](High_Level_Design.md)**: Start here. It covers the overall architecture, threading model, and overarching data flows of the `sfplugin` module.

### 2. Detailed Component Documentation

Due to the deep implementation complexity, the documentation for individual classes has been split into dedicated files. Please refer to the following documents for comprehensive implementation details covering state management, lifecycles, and system interactions:

*   **[CCodec](CCodec.md)**: The core bridge class orchestrating lifecycle states and bridging `MediaCodec` commands to the `Codec2Client`.
*   **[CCodecConfig](CCodecConfig.md)**: The massive translation engine detailing exhaustive lists of parameters and how they affect codec behavior.
*   **[CCodecBufferChannel](CCodecBufferChannel.md)**: Manages the data plane, including buffer allocation, memory pooling, queueing, encryption/DRM, and surface rendering.
*   **[Codec Nodes](CodecNodes.md)**: Contains the compatibility wrappers (`C2NodeImpl`, `C2AidlNode`, `C2OMXNode`) that allow `IGraphicBufferSource` (e.g., cameras/surfaces) to feed data directly into C2 encoders.
*   **[CCodecHelpers](CCodecHelpers.md)**: Details the buffer array managers, pipeline trackers, and capability builders (including `CCodecBuffers`, `PipelineWatcher`, etc.).
*   **[sfplugin/utils/](UTILS_ARCHITECTURE.md)**: Subdirectory containing stateless utilities and mapping structures that translate Codec 2.0 constants to Media Framework values.

## Architectural Goal
The goal of the `sfplugin` is to completely abstract the complexities of the Codec 2.0 block pools, asynchronous work queue models, and parameters from the higher-level Android Media Framework, presenting a seamless and historically-compatible interface to application developers.
