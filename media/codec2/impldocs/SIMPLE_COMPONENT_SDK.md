# Software Component Framework & Reference Drivers (`SimpleC2Component`)

The **`SimpleC2Component`** framework (located in `frameworks/av/media/codec2/components/base/SimpleC2Component.cpp` and `include/SimpleC2Component.h`) provides the standardized reference implementation base class used by all Android software codecs (e.g. `C2SoftAvcDec`, `C2SoftHevcDec`, `C2SoftAacEnc`, `C2SoftOpusDec`).

It serves as the canonical SDK guide for SoC vendors and platform engineers building custom C2 software or hardware codec drivers.

---

## 1. Architectural Concept

Implementing a full `C2Component` from scratch requires writing complex multi-threaded work queues, state machine management, locking primitives, and parameter reflection boilerplate.

`SimpleC2Component` encapsulates all infrastructure boilerplate into a single base class:

<pre class="mermaid">
graph TD
    Client["CCodec / HAL Client"] -->|queue_nb / announce| Base["SimpleC2Component Base Class"]
    Base -->|Thread-Safe Work Queue| Queue[("Internal Work Queue")]
    Queue -->|Background Execution Loop| Worker["Worker Thread: process()"]
    Worker -->|Overridden Hook| Subclass["Driver Subclass: e.g. C2SoftAvcDec"]
    Subclass -->|Decode Frame & Alloc Block| Worker
    Worker -->|Fire Callback| Listener["IComponentListener::onWorkDone()"]
</pre>

---

## 2. Core Execution Loop (`process`)

Subclasses of `SimpleC2Component` override two primary virtual methods to execute core codec logic:

### A. Component Interface Virtual Hooks:
*   **`process(const std::unique_ptr<C2Work> &work, const std::shared_ptr<C2BlockPool> &pool)`**:
    *   Executed sequentially inside the background worker thread for every queued `C2Work` item.
    *   **Input Handling**: Reads raw byte arrays or graphic allocations from `work->input.buffers`.
    *   **Decoding / Encoding**: Calls the underlying codec engine (e.g. libavc, libhevc, libopus).
    *   **Output Allocation**: Requests output blocks (`C2GraphicBlock` or `C2LinearBlock`) from the supplied `C2BlockPool`.
    *   **Completion Setup**: Fills `work->result` (e.g. `C2_OK`), populates `work->worklets.front()->output`, and sets flags (`C2FrameData::FLAG_END_OF_STREAM`).

*   **`drain(uint32_t drainMode, const std::shared_ptr<C2BlockPool> &pool)`**:
    *   Triggered during stream termination or drain requests (`DRAIN_COMPONENT_WITH_EOS`).
    *   Flushes residual delayed frames (such as reordered B-frames) out of the internal codec caches.

*   **`onFlush_sm()`**:
    *   Executed when a pipeline flush is issued. Clears internal codec state buffers synchronously.

---

## 3. Simple C2 Interface Helper (`SimpleC2Interface`)

`SimpleC2Interface` extends `C2ComponentInterface` and integrates with `C2ReflectorHelper` to simplify parameter definition:

```cpp
// Example: Registering a standard AAC decoder parameter helper
class C2SoftAacDec::IntfImpl : public SimpleInterface<void>::BaseParams {
public:
    IntfImpl(const std::shared_ptr<C2ReflectorHelper> &helper)
        : SimpleInterface<void>::BaseParams(
            helper,
            "c2.android.aac.decoder",
            C2Component::KIND_DECODER,
            C2Component::DOMAIN_AUDIO,
            MEDIA_MIMETYPE_AUDIO_AAC) {

        // Define supported input/output stream parameters
        addParameter(
            DefineParam(mSampleRate, C2_PARAMKEY_SAMPLE_RATE)
            .withDefault(new C2StreamSampleRateInfo::output(0u, 44100))
            .withFields({C2F(mSampleRate, value).inRange(8000, 96000)})
            .withSetter(Setter<C2StreamSampleRateInfo::output>::NonStrictValues)
            .build());
    }
};
```

*   **`DefineParam` Helper**: Fluent API builder for parameter definitions, ranges, default values, and validation setters.
*   **Automatic Reflection**: Registers parameter fields into the global reflector service, enabling seamless `querySupportedValues` introspection by `CCodecConfig`.

---

## 4. Work Queue & Threading Security

*   **Single-Threaded Worker Loop**: `SimpleC2Component` runs an internal `WorkHandler` thread loop. `process()` is guaranteed to execute serially, preventing data race conditions inside legacy non-thread-safe C libraries.
*   **State Machine Management**: Enforces strict operational states (UNLOADED, LOADED, RUNNING, TRIPPED, ERROR). If an unrecoverable decoding error occurs, `flagError()` transitions the component to `ERROR` state and notifies the framework.
