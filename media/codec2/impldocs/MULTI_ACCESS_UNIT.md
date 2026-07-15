# Multi-Access-Unit Audio Processing (`MultiAccessUnitHelper`)

The **Multi-Access-Unit (MAU)** processing framework (located in `frameworks/av/media/codec2/hal/common/MultiAccessUnitHelper.cpp` and `MultiAccessUnitInterface`) is a performance optimization layer introduced to dramatically reduce Binder IPC overhead for high-bitrate and high-framerate audio streams.

---

## 1. The Bottleneck: High-Frequency Audio IPC

High-frequency audio formats (such as AAC, Opus, or FLAC) generate small audio frames (Access Units) at rates exceeding hundreds of buffers per second.

Under standard Codec2 operations:
*   Each 20ms audio frame is packaged as an independent `C2Work` item.
*   Each `C2Work` item triggers a separate Binder transaction over IPC between `CCodec` and the HAL process.
*   This creates severe Binder IPC thread starvation, CPU wakeups, and high processing latency for low-power audio playback.

---

## 2. The Solution: Aggregation & Scattering

`MultiAccessUnitHelper` introduces a batching layer that transparently packs multiple small audio Access Units into single large linear buffers before IPC transmission:

<pre class="mermaid">
sequenceDiagram
    autonumber
    participant App as CCodec / Stagefright
    participant MAU as MultiAccessUnitHelper (Gather)
    participant Binder as Binder IPC Boundary
    participant Driver as Codec2 HAL Audio Component

    Note over App,MAU: High-frequency input audio frames (e.g. 10x 50-byte AAC packets)
    App->>MAU: gather(input c2workItems)
    MAU->>MAU: Packs 10 Access Units into 1 large C2LinearBlock
    MAU->>MAU: Attaches C2LargeFrame::output metadata descriptor
    MAU->>Binder: Single Binder IPC Call (queue_nb)
    Binder->>Driver: Receives aggregated C2Work
    Driver->>Driver: Decodes multi-AU block in batch
</pre>

---

## 3. Core Operational Phases

### A. Gathering Phase (`gather`)
When `CCodec` queues work items into an audio component enabled with MAU support:
1.  `MultiAccessUnitHelper::gather()` inspects the target component's threshold limits (`C2LargeFrame::output` or `C2StreamMaxBufferSizeInfo`).
2.  It copies incoming sequential Access Units into a unified `C2LinearBlock` fetched from a linear pool.
3.  It appends Access Unit offset and size metadata structures (`C2AccessUnitInfo`) into the work item parameters.
4.  Once the byte threshold or frame count limit is reached, it dispatches the single combined `C2Work` over Binder.

### B. Scattering Phase (`scatter`)
When a decoder component returns multi-AU output payloads:
1.  `MultiAccessUnitHelper::scatter()` intercepts the completed batch `C2Work`.
2.  It unpacks the large linear block back into discrete single-frame `C2Work` packages.
3.  It updates timestamp offsets (`c2_cntr_t`) for each split frame to maintain perfect audio sync.
4.  It returns the split list back to `CCodec` for application consumption.

---

## 4. Interface Feature Negotiation (`MultiAccessUnitInterface`)

The framework queries whether a HAL component supports multi-access-unit operations via `C2LargeFrame`:

*   **`C2LargeFrame::output`**: Parameter index defining the maximum buffer size threshold and maximum frame count threshold for batching.
*   **Feature Flag Check**: `MultiAccessUnitHelper::isEnabledOnPlatform()` verifies if the system property flags allow MAU batching for the target audio codec MIME type.
