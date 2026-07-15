# Fault Injection & Security Fuzzing Framework (`FAULT_INJECTION_AND_TESTING`)

The **Fault Injection and Fuzzing Subsystem** (located in `frameworks/av/media/codec2/faultinjection/` and `fuzzer/`) provides artificial error injection utilities and security fuzzing targets to ensure Codec2 drivers are resilient against memory crashes, driver hangs, hardware drops, and malformed bitstream exploits.

---

## 1. Core Purpose

Media codecs operate at the boundary between untrusted user input files and elevated system hardware privileges. A fragile driver can cause system server crashes or kernel panics.

Codec2 uses two testing utilities:
*   **Fault Injection Framework (`C2FaultInjection`)**: Dynamically injects artificial failures (memory exhaustion, component hangs, fence delays, Binder IPC loss) during automated CTS/VTS testing.
*   **Coverage-Guided Security Fuzzers (`fuzzer/`)**: Uses LLVM libFuzzer and ASAN/MSAN sanitizers to feed millions of mutated byte streams into Codec2 interfaces to catch buffer overflows, null pointer dereferences, and use-after-free vulnerabilities.

---

## 2. Fault Injection Architecture (`C2FaultInjection`)

`C2FaultInjection` wraps normal Codec2 component implementations and intercepts API calls:

<pre class="mermaid">
graph TD
    CTS[CTS / Test Suite] -->|Queue Work / Config| Injector[C2FaultInjection Wrapper]
    Injector -->|Check Injection Flags| Decision{Inject Error?}
    Decision -->|Memory Failure| FailMem[Return C2_NO_MEMORY]
    Decision -->|Driver Hang| Stall[Sleep Thread / Block Fence]
    Decision -->|Pass Through| Component[Real C2 Component]
    Component -->|Execute Codec| Component
</pre>

### Configurable Injection Vectors:
*   **Allocation Failures**: Simulates Out-Of-Memory (`C2_NO_MEMORY`) conditions when `fetchGraphicBlock()` or `fetchLinearBlock()` is called.
*   **Latency Stalls & Hangs**: Injects artificial millisecond delays inside `queue_nb()` or delays signaling `c2_fence_t` handles to verify watchdog timeout recovery in `PipelineWatcher`.
*   **Binder Loss & Death Simulation**: Disconnects Binder callbacks mid-transaction to verify that `InputBufferManager` death monitors release tracked resources safely without page leaks.

---

## 3. Coverage-Guided Security Fuzzers (`fuzzer/`)

The `fuzzer/` directory contains fuzzing targets for all primary framework entry points:

### Fuzzer Targets:
1.  **CCodec Fuzzer (`C2CCodecFuzzer`)**: Mutates `MediaFormat` dictionaries and input buffers fed into `CCodecBufferChannel`.
2.  **HAL Interface Fuzzers (`C2AidlFuzzer` & `C2HidlFuzzer`)**: Fuzzes Binder parcel payloads sent directly to AIDL/HIDL `IComponent` and `IComponentStore` interfaces.
3.  **Component Fuzzers (`C2SoftAvcDecFuzzer`, `C2SoftAacEncFuzzer`, etc.)**: Feeds malformed bitstream frames directly to software reference codecs to ensure internal parser loops do not crash or execute out-of-bounds reads/writes.
