# 6. The area query

*Normative. Working draft for discussion.*

This section describes how Client V asks OIS X for the platforms in an area. The words used here are defined in [the glossary](glossary.md#terms).

## The gates

A request passes two gates before OIS X answers it. The first gate checks the lifetime of the request.

**SB-0601** The OIS SHALL refuse a request whose `exp` is not exactly `iat` + 30 s.\
*Source: design 6.1–6.2; TS-5* · *Verified by: TV-AQ-001*

**SB-0602** [Provisional: RQ-6] A data client SHALL NOT repeat a request identifier.\
*Source: design 6.3; decision 0001* · *Verified by: TV-AQ-001*

**SB-0603** A receiver MAY cache a response until its expiry.\
*Source: design 6.1; SD6-4* · *Verified by: not testable by vector (caching is private to the receiver)*

```mermaid
sequenceDiagram
    participant C as Client V
    participant O as OIS X
    C->>O: Area query
    O-->>C: Response
```

*Figure: The area query, SD-6.*

## The answer

| Field | Meaning |
| --- | --- |
| `platforms` | The platforms in the area |
| `expires` | The time after which the answer is stale |

## Design rules kept informative

| Design rule | Why |
| --- | --- |
| 6.4–6.5 | They describe the state of the sender, which the protocol does not see. |
