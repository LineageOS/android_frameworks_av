# FilterWrapper

`FilterWrapper` intercepts standard `C2Component` and `C2ComponentInterface` calls to transparently chain one or more filter components after a base Codec2 decoder.

## System Implementation, Architecture & Behavior

### Component Overview
The `FilterWrapper` wraps an underlying image/video decoder component. To the client, the wrapped component appears as a single standard decoder. Internally, the `FilterWrapper` manages a sequential chain of components: `[Base Decoder] -> [Filter 1] -> [Filter 2] -> ...`

### Data Flow & Timing
```mermaid
sequenceDiagram
    participant Client
    participant WrappedDecoder
    participant BaseDecoder
    participant Filter1
    participant Filter2

    Client->>WrappedDecoder: queue_nb(work)
    WrappedDecoder->>BaseDecoder: queue_nb(work)
    BaseDecoder-->>WrappedDecoder: PassingListener: onWorkDone_nb
    WrappedDecoder->>Filter1: queue_nb(work)
    Filter1-->>WrappedDecoder: PassingListener: onWorkDone_nb
    WrappedDecoder->>Filter2: queue_nb(work)
    Filter2-->>WrappedDecoder: LastListener: onWorkDone_nb
    WrappedDecoder-->>Client: onWorkDone_nb(work)
```
- Work is queued to the base decoder.
- Internal `Listener` subclasses (`PassingListener`, `LastListener`) intercept work completion.
- `PassingListener` forwards completed work to the next component in the chain. Control parameters are propagated.
- `LastListener` forwards the final processed work back to the original client.

### State & Lifecycle Management
- `FilterWrapper` synchronizes states across the chain. Calling `start()`, `stop()`, `reset()`, or `release()` on the `WrappedDecoder` iterates through the base decoder and all active filters.
- If any filter fails to transition state, `FilterWrapper` returns `C2_CORRUPTED` as the chain is left in an incoherent state.

### Configurations
- Configurations: The wrapper itself does not have configuration parameters. It transparently routes `config_vb` and `query_vb` queries to the appropriate wrapped component or filter based on their reported `controlParams` and `affectedParams`.

## Requirements Mapping

### Class Requirements
- **WrappedDecoderInterface:** Implements `C2ComponentInterface` to route parameter queries (`query_vb`, `config_vb`) either to the base decoder or the corresponding filter based on `controlParams` and `affectedParams`.
- **WrappedDecoder:** Implements `C2Component` to route data processing (`queue_nb`, `drain_nb`, `flush_sm`) and state changes.

## Guidelines for Safe Extension & Updates

### Extension & Modification
- **Thread Safety:** Modifications to parameter routing (in `WrappedDecoderInterface`) must hold the `mMutex` lock.
- **Queueing Logic:** If a new filter requires a different queueing strategy (e.g., a many-to-one frame aggregator), `PassingListener` must be updated to handle differing input/output frame counts securely.

### Regression Prevention
- **Invariants:**
  - `work->input.ordinal` (including `customOrdinal`) must be preserved as frames pass through the filter chain.
  - State transitions must be applied synchronously to the base decoder and all filters.
- **Dependencies:** Relies heavily on `C2Param` memory layout for deep copying configurations during chaining. Any changes to `C2Param::Copy` behavior will directly impact configuration propagation.
