# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/tidewire/security/advisories/new)
rather than a public issue.

## What tidewire touches

- It only reads capture files: the ones named on the command line, standard
  input for `analyze -`, and files uploaded through the panel. It never
  opens a socket to capture or send packets, and it writes nothing except
  the file `tidewire demo -o` is asked to create.
- Capture files are untrusted input. Every length in them is checked before
  it is used: a record larger than 256 KiB, a block that claims more bytes
  than it holds or an option that runs past its block stops the read with
  an error instead of a large allocation or a panic. The decoders are
  covered by tests with cut and malformed frames.
- Memory is bounded per capture: at most 20 000 connections, 3 000 events
  and 4 000 points per series and connection, with older points thinned.

## The panel

- Captures hold addresses, ports and traffic patterns. The panel listens on
  `127.0.0.1:8760`. An address outside loopback needs `-listen-any`, and
  then also a token (`-token` or `$TIDEWIRE_TOKEN`).
- With a token set, every API request must carry it as a bearer header or a
  `token` query parameter, compared in constant time. `/healthz` and the
  static page are the only open routes; the page asks for the token.
- Uploads are limited by `-max-upload` (256 MiB by default) and can be
  turned off with `-max-upload 0`. An upload that is not a capture is
  refused before anything is kept. Uploaded names are reduced to letters,
  digits, dot, dash and underscore.
- Addresses and names are shown as text, never as HTML, and the pages are
  served under a strict content security policy: scripts and styles come
  from the binary itself, nothing inline, no third-party hosts.
