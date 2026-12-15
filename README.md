<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="tidewire" src="docs/assets/wordmark-light.svg" width="440">
</picture>

Reads packet captures and explains how each TCP connection behaved, and what held it back.

[![ci](https://github.com/betulaydurmuss/tidewire/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/tidewire/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/tidewire/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/tidewire/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-0f6e78)
[![MIT](https://img.shields.io/badge/license-MIT-6b7378)](LICENSE)

## What it does

Point tidewire at a pcap or pcapng file and it follows every TCP connection
in it: how long the handshake took and whether the SYN had to be sent again,
how fast data moved, which segments were sent twice and why (a fast
retransmit after duplicate acknowledgements, a retransmission timeout, a
spurious repeat, or reordering), where data was lost before it reached the
capture point, when the receiver closed its window, when the sender filled
it, how much was in flight and how long it took to ramp up.

Each connection gets findings, a score and a grade, and one **limiter**:
the receiver reading too slowly, packet loss, a receive window too small for
the path, a stall, a reset, a slow handshake, or nothing at all. The answer
comes as a table, JSON or Markdown, or in a panel with a time-sequence graph
of every connection.

tidewire only reads files. It never opens a capture device and never sends
a packet. It has no dependencies beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo simulator] --> C
    R --> C[capture]
    C --> X[decode<br/>link, IP, TCP]
    X --> E[flow engine]
    E --> A[analyze<br/>findings, grade, limiter]
    A --> P[report<br/>table, json, markdown]
    A --> S[panel<br/>API + SSE]
```

The engine, the rules that name each repeat, and how tidewire accounts for
where the capture was taken are described in
[docs/architecture.md](docs/architecture.md).

## Screenshots

The overview: throughput across the capture, and one line per connection
with its repeats, closed windows and resets marked where they happened.

![Overview](docs/screenshots/overview.png)

One connection whose receiver stopped reading. The time-sequence graph shows
data against time, the acknowledgement line with the room in the window
above it, and the closed window in amber; under it, bytes in flight as the
sender saw them and the round-trip samples.

![A connection with a closed window](docs/screenshots/connection-window.png)

A lossy connection: fast retransmits, three timeouts and the data lost
before the capture point.

![A lossy connection](docs/screenshots/connection-loss.png)

| Connections | Findings |
|---|---|
| ![Connections](docs/screenshots/connections.png) | ![Findings](docs/screenshots/findings.png) |

The panel follows the system's light or dark setting.

![Dark](docs/screenshots/dark.png)

## Install

```sh
go install github.com/betulaydurmuss/tidewire/cmd/tidewire@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/tidewire/releases).

## Usage

```sh
# Every connection, worst first, with findings
tidewire analyze capture.pcapng

# Only the ones graded C or worse, as Markdown for a ticket
tidewire analyze -min-grade C -format markdown capture.pcap > report.md

# Fail a CI step when any connection grades worse than B
tidewire analyze -fail-under B load-test.pcap

# One connection in full: both directions and every event
tidewire flow -id 5 capture.pcap

# The panel, on files, on a file tcpdump is still writing, or on the demo
tidewire serve capture.pcap other.pcapng
tidewire serve -follow /tmp/live.pcap      # with: tcpdump -i eth0 -w /tmp/live.pcap
tidewire serve -demo                       # http://127.0.0.1:8760/

# Write the demo capture to look at in other tools
tidewire demo -o demo.pcap
```

```
$ tidewire analyze -limit 4 demo.pcap
demo.pcap  pcap/ethernet  23 flows  21629 packets (0 not TCP)  26s
median handshake 32ms  retransmitted segments 64  window closed 2.5s  findings: 3 bad, 6 warn, 2 info

GRADE  ID  CLIENT            SERVER              STATE    DURATION  DOWN     UP     GOODPUT     RTT    REXMIT  LIMITER
D  58  5   192.0.2.10:50111  198.51.100.31:443   closed   24s       3.0 MiB  410 B  1.1 Mbit/s  60ms   53      loss
D  58  10  192.0.2.10:50112  203.0.113.40:8443   closed   6.0s      4.0 MiB  300 B  5.7 Mbit/s  30ms   0       receiver
C  70  12  192.0.2.10:50114  198.51.100.20:8080  refused  24ms      0 B      0 B    -           -      0       handshake
B  88  3   192.0.2.10:50113  203.0.113.77:80     closed   5.9s      2.0 MiB  220 B  3.2 Mbit/s  160ms  0       window

FINDINGS

#5 192.0.2.10:50111 -> 198.51.100.31:443  (loss: Packet loss forced retransmissions and cut the sending rate.)
  bad   Retransmission timeouts. The server waited for its timer 3 time(s); each wait is at least 200 ms of silence.
  warn  Retransmissions from the server. 53 of 2174 data segments (2.4%) were sent again: 43 fast, 3 after a timeout, 0 spurious, 7 other.
  ...
```

### Reading the results

- **Where the capture was taken matters.** Every time is as seen at the
  capture point. Next to a client, the server's data is acknowledged almost
  at once, so the round trips worth reading are the handshake and those of
  the client's own data. tidewire notices this from the handshake and
  reconstructs the server's flight from acknowledgements one round trip
  old; such figures are marked as estimated.
- **Goodput** is new data per second while data was moving, not over the
  whole life of the connection.
- **Grades** start at 100: 30 off for each bad finding and 12 for each
  warning. A from 90, B from 76, C from 60, D from 40.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Ethernet (with VLAN and QinQ
tags), BSD loopback, raw IP, Linux cooked captures v1 and v2. IPv4 and IPv6
with extension headers. Captures with a snap length are fine: the payload
size comes from the IP header.

### Container

```sh
docker build -t tidewire .
docker run --rm -p 127.0.0.1:8760:8760 -e TIDEWIRE_TOKEN=change-me tidewire
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, with uploads off.

## Security note

tidewire reads untrusted files: every length in a capture is checked before
use, and memory per capture is bounded. The panel listens on loopback by
default; any other address needs `-listen-any` and a token. Uploads are
size-limited and can be turned off with `-max-upload 0`. The demo uses only
documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32). See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
