# Codec2 System Properties

Codec2's behavior and features can be dynamically adjusted or overridden via several Android system properties (`setprop`). These properties are usually used for debugging, hardware workarounds, or fine-tuning performance.

## 1. Memory and Buffer Management

*   **`debug.c2.use_dmabufheaps`** (Integer): If set to a non-zero value, forces Codec2 to allocate buffers using the modern **DMA-BUF Heaps** framework instead of the legacy ION framework.
*   **`debug.stagefright.c2-poolmask`** (Integer): Overrides and controls which types of memory allocators (BlockPools) the codec is allowed to use.
*   **`debug.codec2.bqpool_dealloc_after_stop`** (Boolean): If set to `1` or `true`, the BufferQueue pool is aggressively deallocated immediately after the codec stops, preventing out-of-memory errors on limited graphics memory devices.

## 2. Codec Lifecycle and Teardown

*   **`debug.codec2.stop_hal_before_surface`** (Boolean): Alters the shutdown sequence. If `true`, the Codec2 HAL is stopped *before* the output surface is released, fixing hardware-specific race conditions where detaching a surface before pipeline flush causes panics.
*   **`debug.stagefright.ccodec_timeout_mult`** (Integer): Acts as a multiplier for internal timeout deadlines in `CCodec` (default is 1). Setting this to a higher number prevents false ANRs or timeout crashes on slower hardware or emulators.

## 3. Input Surfaces (Video Encoding)

*   **`debug.stagefright.c2inputsurface`** (Integer): Controls the activation and backend selection of the Codec2 Input Surface (used heavily in video encoding). It accepts three distinct configuration states:
    *   **`-1`**: Explicitly disables the Codec2 input surface entirely. `CCodec` will bypass `Codec2Client` and fall back to creating a raw `AidlGraphicBufferSource` (legacy routing).
    *   **`0` (Default)**: Intentionally bypasses the Codec2 Input Surface and falls back to using the legacy **OMX Input Surface** via `CreateOmxInputSurface()`. As a safety mechanism on mixed 32/64-bit architecture devices, it deliberately blocks `GraphicMetadataBuffer` allocations for 64-bit processes to prevent cross-boundary metadata corruption.
    *   **`1` (or greater)**: Explicitly forces the Codec2 Input Surface to use the modern **AIDL** backend. Because the AIDL backend safely serializes IPC data, this state actively unlocks `GraphicMetadataBuffer` allocations on mixed 32/64-bit systems.
*   **`debug.stagefright.snap_timestamps`** (Integer): Forces input surface timestamps to "snap" to the nearest expected frame boundary, which helps fix stuttering in variable-frame-rate screen recordings.

## 4. Configuration and Parameter Handling

*   **`debug.stagefright.ccodec_delayed_params`** (Boolean): If enabled, `CCodec` delays applying dynamic parameter changes to align strictly with buffer boundaries.
*   **`debug.stagefright.ccodec_strict_type`** / **`debug.stagefright.ccodec_lax_type`** (Boolean): Dictates how strict `CCodec` should be when validating parameter types and values passed from the application layer.

## 5. Software Codec Specific (`swcodec` APEX)

*   **`debug.c2.gav1.numthreads`** and **`debug.dav1d.numthreads`** (Integer): Manually overrides the number of worker threads used by the AV1 software decoders (`libgav1` and `libdav1d`).
*   **`ro.media.swcodec.hevc.allow_400`** (Boolean): A read-only property that enables the software HEVC (H.265) decoder to process and output pure monochrome (4:0:0 color format) video streams.
*   **AAC Dynamic Range Compression (DRC) Overrides**: `aac_drc_reference_level`, `aac_drc_cut`, `aac_drc_boost`, `aac_drc_heavy`, `aac_drc_enc_target_level`, and `ro.aac_drc_effect_type` override standard AAC DRC behavior for OEM audio tuning.
*   **DAV1D Software Decoder Dumping**: `debug.dav1d.enabledumping`, `debug.dav1d.numframestodump`, and `debug.dav1d.startingframetodump` are used to dump intermediate AV1 decoded frames to the filesystem for visual debugging.

## 6. Codec2 Framework Selection & Discovery

*   **`media.c2.hal.selection`** (String): Overrides the default Codec2 HAL framework selection (e.g., `"hidl"` vs `"aidl"`).
*   **`debug.stagefright.ccodec`** (Integer): A bitmask property. If `(option & 4) == 0`, it completely disables `CCodec` discovery, bypassing the Codec2 framework and forcing the system to fall back to legacy `OMX` codecs.

## 7. Logging & Debugging

*   **`debug.stagefright.fps`** (Boolean): If set to `true`, activates detailed internal framerate and frame-drop logging metrics directly inside `CCodecBufferChannel` during rendering.

---

## 8. System Property Dependencies

There are several explicit and logical dependencies among the listed system properties within the Codec2 codebase. Some properties will completely override, disable, or render others irrelevant if they are set together:

### A. The Codec Teardown Dependency
*   **Properties:** `debug.codec2.stop_hal_before_surface` AND `debug.codec2.bqpool_dealloc_after_stop`
*   **Dependency:** In `C2Store.cpp`, there is a direct logic branch that links these two. If `stop_hal_before_surface` is set to `true`, the system completely ignores `bqpool_dealloc_after_stop`.
*   **Why:** Reordering the HAL shutdown to happen before surface detachment fundamentally changes how memory buffers are tracked during teardown, meaning aggressive BufferQueue deallocation is no longer safe or necessary.

### B. The Memory Allocation Dependency
*   **Properties:** `debug.stagefright.c2-poolmask` AND `debug.c2.use_dmabufheaps`
*   **Dependency:** `use_dmabufheaps` only takes effect if the system selects the `ION` allocator.
*   **Why:** `c2-poolmask` decides the top-level memory allocator type (e.g., ION, Gralloc BufferQueue, or purely software BLOB). If you use `c2-poolmask` to force the codec to use only BufferQueues or BLOBs, the `use_dmabufheaps` property becomes a no-op because the ION allocator backend (which would normally process the dmabuf heap override) is never instantiated.

### C. The Input Surface Dependency
*   **Properties:** `debug.stagefright.c2inputsurface` AND `debug.stagefright.snap_timestamps`
*   **Dependency:** `snap_timestamps` modifies the behavior of the Codec2 input surface module.
*   **Why:** If you set `c2inputsurface` to `-1` (which explicitly disables the Codec2 input surface and falls back to legacy `SurfaceMediaSource` routing), the `snap_timestamps` property will no longer affect Codec2, as the entire C2 input surface layer is bypassed.

### D. The Parameter Validation Conflict
*   **Properties:** `debug.stagefright.ccodec_strict_type` AND `debug.stagefright.ccodec_lax_type`
*   **Dependency:** These two are logical opposites controlling how strictly `CCodecConfig` parses configuration parameters from the app.
*   **Why:** While the code reads both, enabling both simultaneously creates conflicting behavior where the framework tries to aggressively reject mismatched parameter sizes (`strict`) while simultaneously allowing fallback mappings (`lax`). They should never be set to `true` at the same time.
