# Codec2 Component Store & Plugin Discovery

The `C2ComponentStore` is the entry point for Codec2 framework. It is responsible for enumerating available components (plugins), providing their static traits (capabilities), and instantiating them.

---

## 1. The Platform Component Store (`C2PlatformComponentStore`)

Android implements the standard store via `C2PlatformComponentStore`. It acts as the central registry for all hardware and software codecs on the device.

### A. Plugin Loading Architecture
When the media framework initializes, the store scans specific system and vendor partitions for Codec2 plugins (shared libraries, typically named `libcodec2_soft_*.so` for software or `libcodec2_*.so` for vendor hardware).

1.  **Scanning**: The store looks into predefined paths (like `/vendor/lib/hw/` or APEX modules).
2.  **Loading**: It uses `dlopen` to load the plugin libraries.
3.  **Registration**: It looks for a standardized C-API entry point (e.g., `CreateCodec2Store`) to fetch the plugin's `C2ComponentStore` interface, and registers its components into the global platform store.

---

## 2. Component Traits & Aliases

Before a heavy `C2Component` engine is instantiated, the framework needs to know its capabilities to determine if it is the right codec for a specific media file.

### A. `C2Component::Traits`
Every registered component broadcasts its **Traits**, which include:
*   **Name**: A unique canonical name (e.g., `c2.android.avc.decoder`).
*   **Domain**: Whether it handles Video, Audio, or Image data.
*   **Kind**: Whether it is an Encoder or Decoder.
*   **Rank**: A priority score. Lower rank means higher priority (used to prefer hardware codecs over software fallbacks).
*   **MIME Types**: The media formats it supports (e.g., `video/avc`).

### B. Aliases
A single underlying component can expose multiple names or **Aliases**. For instance, a single software component might register itself under multiple aliases if it supports decoding multiple legacy formats.

---

## 3. The Discovery Pipeline (MediaCodec Integration)

When a Java application calls `MediaCodec.createDecoderByType("video/avc")`:
1.  **MediaCodecList**: Stagefright queries the `C2PlatformComponentStore` for all components matching the `video/avc` MIME type.
2.  **Sorting by Rank**: The framework sorts the matching components by their `Rank` (favoring vendor hardware drivers).
3.  **Instantiation**: It requests the store to create the `C2Component` instance using the canonical name of the highest-ranked candidate.
