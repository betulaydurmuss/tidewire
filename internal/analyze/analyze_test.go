package analyze

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/decode"
	"github.com/betulaydurmuss/tidewire/internal/flow"
)

var (
	cli = netip.MustParseAddrPort("192.0.2.10:51000")
	srv = netip.MustParseAddrPort("198.51.100.20:443")
	t0  = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
)

type script struct {
	e      *flow.Engine
	cscale int8
	sscale int8
	sack   bool
}

func newScript() *script {
	return &script{e: flow.New(flow.Config{}), cscale: 7, sscale: 7, sack: true}
}

func (s *script) pkt(ms float64, fromClient bool, seq, ack uint32, fl decode.Flags, n int, win uint16, opt decode.Options) {
	a, b := cli, srv
	if !fromClient {
		a, b = srv, cli
	}
	p := decode.Packet{Src: a.Addr(), Dst: b.Addr(), PayloadLen: n}
	p.TCP = decode.TCP{SrcPort: a.Port(), DstPort: b.Port(), Seq: seq, Ack: ack, Flags: fl, Window: win, Opt: opt}
	s.e.Feed(t0.Add(time.Duration(ms*float64(time.Millisecond))), p)
}

func (s *script) open(rttMs float64) {
	s.pkt(0, true, 100, 0, decode.SYN, 0, 65535, decode.Options{MSS: 1460, WScale: s.cscale, SACKPermitted: s.sack})
	s.pkt(rttMs, false, 500, 101, decode.SYN|decode.ACK, 0, 65535, decode.Options{MSS: 1460, WScale: s.sscale, SACKPermitted: s.sack})
	s.pkt(rttMs+0.5, true, 101, 501, decode.ACK, 0, 2048, decode.Options{WScale: -1})
}

func (s *script) data(ms float64, off, n int) {
	s.pkt(ms, false, 501+uint32(off), 101, decode.ACK, n, 2048, decode.Options{WScale: -1})
}

func (s *script) ack(ms float64, off int, win uint16) {
	s.pkt(ms, true, 101, 501+uint32(off), decode.ACK, 0, win, decode.Options{WScale: -1})
}

// bulk sends total bytes in 1000-byte segments, acknowledging every two.
func (s *script) bulk(startMs float64, total int, win uint16, skip map[int]bool) float64 {
	ms := startMs
	for off := 0; off < total; off += 1000 {
		ms += 0.1
		if !skip[off] {
			s.data(ms, off, 1000)
		}
		if (off/1000)%2 == 1 {
			ms += 0.05
			s.ack(ms, off+1000, win)
		}
	}
	return ms
}

func (s *script) result(t *testing.T) (*flow.Flow, Result) {
	t.Helper()
	fs := s.e.Flows()
	if len(fs) == 0 {
		t.Fatal("no flows")
	}
	fs[0].Finish()
	return fs[0], Assess(fs[0])
}

func codes(r Result) string {
	var c []string
	for _, f := range r.Findings {
		c = append(c, f.Code)
	}
	return strings.Join(c, ",")
}

func TestHealthyBulk(t *testing.T) {
	s := newScript()
	s.open(30)
	s.bulk(40, 200_000, 4096, nil)
	_, r := s.result(t)
	if r.Score != 100 || r.Grade != "A" || len(r.Findings) != 0 {
		t.Fatalf("score %d findings %s", r.Score, codes(r))
	}
	if r.Limiter != LimitApplication && r.Limiter != LimitNone {
		t.Fatalf("limiter %s", r.Limiter)
	}
	if r.Dirs[1].Goodput <= 0 {
		t.Fatal("goodput")
	}
}

func TestRefused(t *testing.T) {
	s := newScript()
	s.pkt(0, true, 100, 0, decode.SYN, 0, 65535, decode.Options{WScale: -1})
	s.pkt(1, false, 0, 101, decode.RST|decode.ACK, 0, 0, decode.Options{WScale: -1})
	_, r := s.result(t)
	if r.Limiter != LimitHandshake || r.Findings[0].Code != "refused" || r.Grade == "A" {
		t.Fatalf("%+v", r)
	}
}

func TestNoAnswer(t *testing.T) {
	s := newScript()
	s.pkt(0, true, 100, 0, decode.SYN, 0, 65535, decode.Options{WScale: -1})
	s.pkt(1000, true, 100, 0, decode.SYN, 0, 65535, decode.Options{WScale: -1})
	_, r := s.result(t)
	if r.Limiter != LimitHandshake || !has(r, "no-answer") || !strings.Contains(r.Findings[0].Detail, "2 SYN") {
		t.Fatalf("%+v", r)
	}
}

func TestLossIsTheLimiter(t *testing.T) {
	s := newScript()
	s.open(30)
	skip := map[int]bool{}
	for off := 10_000; off < 100_000; off += 10_000 {
		skip[off] = true
	}
	ms := s.bulk(40, 100_000, 4096, skip)
	// Repair every hole with a late repeat.
	for off := range skip {
		ms += 300
		s.data(ms, off, 1000)
	}
	_, r := s.result(t)
	if r.Limiter != LimitLoss || !has(r, "retransmissions") || !has(r, "not-captured") {
		t.Fatalf("limiter %s findings %s", r.Limiter, codes(r))
	}
	if r.Dirs[1].RepeatRate < 0.05 || r.Grade == "A" {
		t.Fatalf("rate %.3f grade %s", r.Dirs[1].RepeatRate, r.Grade)
	}
}

func TestReceiverClosesWindow(t *testing.T) {
	s := newScript()
	s.open(30)
	s.data(40, 0, 1000)
	s.ack(41, 1000, 0)
	s.ack(3041, 1000, 2048)
	s.data(3060, 1000, 1000)
	s.ack(3061, 2000, 2048)
	_, r := s.result(t)
	if r.Limiter != LimitReceiver || !has(r, "zero-window") {
		t.Fatalf("limiter %s findings %s", r.Limiter, codes(r))
	}
	for _, f := range r.Findings {
		if f.Code == "zero-window" && f.Severity != Bad {
			t.Fatalf("closed most of the time should be bad: %+v", f)
		}
	}
}

func TestNoWindowScaling(t *testing.T) {
	s := newScript()
	s.cscale, s.sscale = -1, -1
	s.open(80)
	ms := 90.0
	off := 0
	for off < 1_200_000 {
		for range 40 {
			s.data(ms, off, 1000)
			off += 1000
			ms += 0.05
		}
		ms += 80
		s.ack(ms, off, 65535)
	}
	_, r := s.result(t)
	if !has(r, "no-window-scaling") || r.Limiter != LimitWindow {
		t.Fatalf("limiter %s findings %s", r.Limiter, codes(r))
	}
}

func TestShortFlow(t *testing.T) {
	s := newScript()
	s.open(20)
	s.data(30, 0, 500)
	s.ack(31, 500, 2048)
	_, r := s.result(t)
	if r.Limiter != LimitShort || r.Grade != "A" {
		t.Fatalf("%+v", r)
	}
}

func TestGrades(t *testing.T) {
	for score, want := range map[int]string{100: "A", 90: "A", 80: "B", 64: "C", 45: "D", 10: "F"} {
		if g := grade(score); g != want {
			t.Errorf("grade(%d) = %s, want %s", score, g, want)
		}
	}
}

func TestFormatting(t *testing.T) {
	if ms(1500*time.Microsecond) != "1.5 ms" || ms(2*time.Second) != "2.0 s" || ms(42*time.Millisecond) != "42 ms" || ms(12*time.Second) != "12 s" {
		t.Fatal("ms")
	}
	if size(65535) != "64 KiB" || size(3<<20) != "3.0 MiB" || size(10) != "10 B" {
		t.Fatal("size")
	}
	if rate(6.5e6) != "6.5 Mbit/s" || rate(2e9) != "2.0 Gbit/s" || rate(5000) != "5 kbit/s" || rate(5) != "5 bit/s" {
		t.Fatal("rate")
	}
}

func TestSummary(t *testing.T) {
	good := newScript()
	good.open(30)
	good.bulk(40, 50_000, 4096, nil)
	gf, gr := good.result(t)

	bad := newScript()
	bad.pkt(0, true, 100, 0, decode.SYN, 0, 65535, decode.Options{WScale: -1})
	bad.pkt(1, false, 0, 101, decode.RST|decode.ACK, 0, 0, decode.Options{WScale: -1})
	bf, br := bad.result(t)

	rows := []Row{RowOf(gf, gr, t0), RowOf(bf, br, t0)}
	s := Summarize(rows, []Result{gr, br}, time.Second)
	if s.Flows != 2 || s.Grades["A"] != 1 || s.Limiters[LimitHandshake] != 1 || s.Findings[Bad] != 1 {
		t.Fatalf("%+v", s)
	}
	if len(s.Worst) != 1 || s.Worst[0].Grade == "A" || s.MedianRTT == 0 {
		t.Fatalf("worst %+v median %v", s.Worst, s.MedianRTT)
	}
	if len(rows[1].Marks) != 1 || rows[1].Marks[0].Kind != "reset" || rows[1].Worst != "Connection refused" {
		t.Fatalf("marks %+v", rows[1])
	}
}
