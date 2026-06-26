# Codec2BufferUtils Implementation Details

## Overview
`Codec2BufferUtils` provides utility functions and helper classes for managing and converting media buffers within the Codec 2.0 (`sfplugin`) integration layer. It specifically handles format conversions between Android's `MediaImage` / `C2GraphicView` abstractions and raw memory pools.

## 1. System Implementation, Architecture & Behavior
### Configurations
`Codec2BufferUtils` functions react based on the provided inputs (like image dimensions, specific YUV layouts like NV12 vs NV21, and color matrices) rather than global configuration flags.

## System Interaction
This file interacts heavily with:
*   **Codec 2.0 HAL:** Through `C2GraphicView`, `C2Buffer`, and `C2MemoryBlock`.
*   **Android Media Framework:** Through `MediaImage2` descriptors and `ABuffer`.
*   **Software Codecs:** It contains software-based pixel format conversions (e.g., RGB to Planar YUV 420) and memory copying routines that are often utilized when dealing with software codecs or byte-buffer mode clients.

## State Management
*   **Static Utility Functions:** Functions like `ConvertRGBToPlanarYUV`, `IsYUV420`, and `ImageCopy` are stateless.
*   **`GraphicView2MediaImageConverter`:** Maintains state regarding the dimensions, color formats, backing `ABuffer`, and the target `MediaImage2`. It temporarily holds wrappers to allow mapping `C2GraphicView` buffers into framework `ABuffer` types.
*   **`MemoryBlockPool`:** A mini-pool manager that retains a stateful implementation (`Impl`) internally to manage and vend `MemoryBlock` instances for raw buffer allocations.

## Life Cycle
*   **Initialization:** For `GraphicView2MediaImageConverter`, initialization happens via its constructor which wraps a `C2GraphicView`. Callers must check `initCheck()` to ensure the mapping/wrapper was successfully constructed.
*   **Tearing Down:** Destructors handle the release of mapped `ABuffer` instances and the destruction of the `MemoryBlockPool`.
*   **Interfaces:** Errors during operations like `ImageCopy` or format conversions return standard Android `status_t` codes (e.g., `OK`, `NO_MEMORY`). Callers must handle these appropriately.
