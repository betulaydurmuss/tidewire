# Architecture

tidewire is one binary with no dependencies outside the Go standard
library. A capture moves through five stages; the CLI and the panel share
all of them.

```mermaid
flowchart LR
    F[pcap / pcapng file<br/>upload, or growing file] --> R[pcap<br/>reader, follow]
    D[demo<br/>TCP simulator] --> C
    R --> C[capture<br/>decode + feed]
    C --> X[decode<br/>link, IP, TCP, options]
    X --> E[flow<br/>engine]
    E --> A[analyze<br/>findings, score, limiter]
    A --> P[report<br/>table, json, markdown]
    A --> S[server<br/>API, SSE, panel]
```

## Packages

| Package | Job |
|---|---|
| `internal/pcap` | Reads classic pcap (micro- and nanosecond, either byte order) and pcapng (section, interface, enhanced, simple and obsolete packet blocks; `if_tsresol` and `if_tsoffset`). Writes classic pcap. `Follow` turns a file still being written into a reader that waits at its end. |
| `internal/decode` | Ethernet with stacked VLAN tags, BSD null and loop, raw IP, Linux cooked v1 and v2; IPv4 and IPv6 with extension headers; TCP with MSS, window scale, SACK and timestamps. The payload length comes from the IP header, so captures with a snap length still count every byte. `Build` makes frames for tests and the demo. |
| `internal/flow` | The engine. It keeps one `Flow` per four-tuple and follows both directions: sequence numbers unwrapped to 64-bit offsets, the handshake, acknowledgements and windows, round-trip samples, repeats and their kind, reordering, gaps, closed and full windows, keep-alives, probes, stalls and port reuse. |
| `internal/analyze` | Turns a flow into findings with a severity, a 0–100 score, a grade and the limiter: the one thing that most held the connection back. |
| `internal/capture` | Decodes packets into the engine under a lock, caches the overview by version, clones a flow for the detail view, and tells subscribers when anything changed. |
| `internal/report` | Table, JSON and Markdown output for `analyze` and `flow`. |
| `internal/demo` | A small event-driven TCP simulator: congestion window with slow start, fast retransmit and NewReno recovery, retransmission timer with backoff, receive buffer with a reading application, silly-window avoidance, persist probes, a bottleneck link and random or chosen losses. It plays a set of connections and records them as a capture next to the client would. |
| `internal/server` | JSON API, server-sent events, upload, report download and the embedded panel. |

## Reading a sequence space

Each direction keeps its initial sequence number and its highest offset so
far. A new sequence number becomes an offset by taking the signed 32-bit
distance from the current highest point, which survives wrap-around and
keeps old repeats negative relative to new data.

A segment whose end is not beyond the highest point is a repeat or a
reordering. It is named in this order:

1. **spurious**: everything in it was already acknowledged;
2. **fast retransmit**: the receiver sent two or more duplicate
   acknowledgements for exactly this sequence number, recently enough that
   the repeat answers them (up to a round trip and a quarter, plus 20 ms,
   since near the receiver the repeat arrives a full path after the
   duplicates left);
3. **out of order**: it came within the reordering window (3 ms, or the
   round trip if shorter) of the segment that last advanced the sequence;
4. **timeout**: the sender was silent for at least 200 ms or a round trip
   before it;
5. otherwise a plain **retransmit**.

A segment that starts beyond the highest point leaves a gap: those bytes
were lost before the capture point.

## Where the capture was taken

All times are as seen at the capture point. If the SYN to SYN/ACK time is
more than twice the SYN/ACK to ACK time, the capture sat next to the
client, and for the server's data the engine reconstructs what the server
knew: flight is the highest sequence sent minus the acknowledgement the
client sent one server round trip earlier, and the window is the one
advertised then. These figures are marked as estimated.

## Live updates

The panel subscribes to `/api/stream`. A capture's version grows with
every packet; the stream sends the capture list at most twice a second
when something changed, and the page redraws at most every two seconds,
never while a range is being dragged on the graph.
