# Contributing

Issues and pull requests are welcome.

- Keep to the standard library; tidewire has no dependencies and should
  stay that way.
- Run `go test -race ./...` and `golangci-lint run` before opening a pull
  request.
- A connection judged wrongly is the most useful report there is. If you
  can, cut the capture down to that connection (`tcpdump -r in.pcap -w
  one.pcap 'port 50111'`), replace anything private, and attach it; or
  describe the packets and add them as a case in
  `internal/flow/flow_test.go`, which builds segments by hand.
- New behaviour in the simulator belongs in `internal/demo`, with a
  scenario that shows it and an expectation in `demo_test.go`.
- The panel is plain HTML, CSS and JavaScript under `internal/server/ui`.
  The content security policy forbids inline scripts and styles, including
  `style` attributes in markup.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
