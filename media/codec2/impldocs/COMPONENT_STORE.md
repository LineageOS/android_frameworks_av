# Codec2 Component Store & Plugin Discovery

The `C2ComponentStore` is the entry point for the Codec2 framework. It is responsible for enumerating available components (plugins), providing their static traits (capabilities), caching global store parameters, and instantiating components.

---

## 1. Multi-Store Hierarchy & Component Lookup Order

Android implements a multi-level store hierarchy to resolve codec creation requests across platform, vendor, and plugin boundaries:

<pre class="mermaid">
graph TD
    Client["MediaCodec / Stagefright"] -->|Lookup MIME / Name| Plat["1. Platform Store: C2PlatformComponentStore"]
    Plat -->|Check Vendor Registry| Vendor["2. Vendor Store: StoreImpl"]
    Vendor -->|Check Post-Processing Plugins| Plugin["3. Filter Plugin Store: FilterWrapper"]
    Plugin -->|Return Component Instance| Client
</pre>

1.  **Platform Component Store (`C2PlatformComponentStore`)**: Manages system-wide codec registrations, APEX software reference codecs, and serves as the top-level dispatch entry point for Stagefright.
2.  **Vendor Store (`StoreImpl`)**: Lives inside the standalone vendor HAL service process (`android.hardware.media.c2-default-service`). It scans `/vendor/lib64/` to instantiate SoC-specific hardware acceleration drivers.
3.  **Filter Plugin Store (`FilterWrapper`)**: Wraps component instances with custom post-processing filters when registered by OEMs.

---

## 2. Dynamic Plugin Loading Architecture

When the media framework initializes, the store scans predefined system and vendor partitions for Codec2 shared libraries (`.so`):

1.  **Scanning**: The store inspects `/apex/com.android.media.swcodec/lib64/` (for Mainline software codecs) and `/vendor/lib64/hw/` (for vendor hardware codecs).
2.  **Dynamic Loading**: Uses `dlopen` to load the plugin libraries.
3.  **C-API Hook Registration**: Queries standard exported C-API entry points (`CreateCodec2Store`, `DestroyCodec2Store`) to retrieve the plugin's `C2ComponentStore` interface.

---

## 3. Component Traits & Ranking System

Before a heavy `C2Component` engine is instantiated, the framework queries static **Traits** to determine if a component matches the application's media format:

### A. `C2Component::Traits` Structure:
*   **Name**: Unique canonical name (e.g. `c2.android.avc.decoder` for software, `c2.vendor.avc.decoder` for hardware).
*   **Domain**: `DOMAIN_VIDEO`, `DOMAIN_AUDIO`, or `DOMAIN_IMAGE`.
*   **Kind**: `KIND_DECODER` or `KIND_ENCODER`.
*   **Rank**: Priority score. Lower rank indicates higher priority. Vendor hardware drivers are assigned lower rank numbers (higher priority) than platform software fallbacks.
*   **MIME Types**: Supported format media types (e.g. `video/hevc`, `audio/mp4a-latm`).
*   **Aliases**: Secondary search names used for backward compatibility with legacy OMX naming conventions.

---

## 4. Store Parameter Caching (`StoreParameterCache`)

Querying component capabilities repeatedly over Binder IPC can be expensive. `C2ComponentStore` relies on **`StoreParameterCache`**:

*   **Global Parameter Scope**: Caches store-wide system parameters (e.g. global memory allocation ceilings, global vendor extension capabilities) at the store level.
*   **Lazy Instantiation**: Clients can query supported parameter fields without triggering component allocations or invoking `dlopen()` on underlying hardware libraries until a full decoding session is requested.

---

## 5. Fallback & Creation Failure Resolution

If creating a primary hardware codec fails (e.g. hardware instance allocation fails due to resource exhaustion or camera hardware lock contention):
1.  Stagefright catches the creation error (`C2_NO_MEMORY` or `C2_CORRUPTED`).
2.  `C2PlatformComponentStore` re-evaluates the ranked candidate list for the requested MIME type.
3.  It automatically falls back to the secondary software reference component (e.g. `c2.android.avc.decoder`), ensuring continuous video playback without throwing fatal app crashes.
