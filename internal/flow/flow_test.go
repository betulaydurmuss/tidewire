package flow

import (
	"net/netip"
	"testing"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/decode"
)

var (
	cli = netip.MustParseAddrPort("192.0.2.10:51000")
	srv = netip.MustParseAddrPort("198.51.100.20:443")
	t0  = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
)

// conv drives an engine with one connection.
type conv struct {
	t      *testing.T
	e      *Engine
	now    time.Time
	cisn   uint32
	sisn   uint32
	cwnd   uint16
	swnd   uint16
	cscale int8
	sscale int8
}

func newConv(t *testing.T) *conv {
	return &conv{t: t, e: New(Config{}), now: t0, cisn: 1000, sisn: 5000, cwnd: 65535, swnd: 65535, cscale: -1, sscale: -1}
}

func (c *conv) at(ms float64) *conv {
	c.now = t0.Add(time.Duration(ms * float64(time.Millisecond)))
	return c
}

func (c *conv) send(fromClient bool, seq, ack uint32, fl decode.Flags, n int, win uint16, opt decode.Options) {
	p := decode.Packet{PayloadLen: n}
	p.TCP = decode.TCP{Seq: seq, Ack: ack, Flags: fl, Window: win, Opt: opt}
	a, b := cli, srv
	if !fromClient {
		a, b = srv, cli
	}
	p.Src, p.Dst = a.Addr(), b.Addr()
	p.TCP.SrcPort, p.TCP.DstPort = a.Port(), b.Port()
	c.e.Feed(c.now, p)
}

// handshake at 0, 40 and 41 ms.
func (c *conv) handshake() {
	c.at(0).send(true, c.cisn, 0, decode.SYN, 0, c.cwnd, decode.Options{MSS: 1460, WScale: c.cscale, SACKPermitted: true})
	c.at(40).send(false, c.sisn, c.cisn+1, decode.SYN|decode.ACK, 0, c.swnd, decode.Options{MSS: 1400, WScale: c.sscale})
	c.at(41).send(true, c.cisn+1, c.sisn+1, decode.ACK, 0, c.cwnd, decode.Options{WScale: -1})
}

// srvData sends n bytes at relative offset off from the server.
func (c *conv) srvData(ms float64, off, n int) {
	c.at(ms).send(false, c.sisn+1+uint32(off), c.cisn+1, decode.ACK, n, c.swnd, decode.Options{WScale: -1})
}

// cliAck acknowledges relative offset off of the server's data.
func (c *conv) cliAck(ms float64, off int, win uint16) {
	c.at(ms).send(true, c.cisn+1, c.sisn+1+uint32(off), decode.ACK, 0, win, decode.Options{WScale: -1})
}

func (c *conv) flow() *Flow {
	fs := c.e.Flows()
	if len(fs) != 1 {
		c.t.Fatalf("want 1 flow, got %d", len(fs))
	}
	fs[0].Finish()
	return fs[0]
}

func TestHandshake(t *testing.T) {
	c := newConv(t)
	c.handshake()
	f := c.flow()
	hs := f.Handshake
	if !hs.SawSYN || !hs.SawSYNACK || !hs.SawACK || f.State != StateEstablished {
		t.Fatalf("handshake %+v state %s", hs, f.State)
	}
	if hs.ServerRTT != 40*time.Millisecond || hs.ClientRTT != time.Millisecond {
		t.Fatalf("rtts %v %v", hs.ServerRTT, hs.ClientRTT)
	}
	if f.Client != cli.String() || f.Server != srv.String() || f.Midstream {
		t.Fatalf("sides %s %s", f.Client, f.Server)
	}
	if f.Dirs[ToServer].MSS != 1460 || f.Dirs[ToClient].MSS != 1400 || !f.Dirs[ToServer].SACK {
		t.Fatalf("options %+v %+v", f.Dirs[0], f.Dirs[1])
	}
}

func TestSYNRetryAndRefused(t *testing.T) {
	c := newConv(t)
	c.at(0).send(true, c.cisn, 0, decode.SYN, 0, 1000, decode.Options{WScale: -1})
	c.at(1000).send(true, c.cisn, 0, decode.SYN, 0, 1000, decode.Options{WScale: -1})
	c.at(1040).send(false, 0, c.cisn+1, decode.RST|decode.ACK, 0, 0, decode.Options{WScale: -1})
	f := c.flow()
	if f.Handshake.SYNRetries != 1 || f.State != StateRefused || f.Dirs[ToClient].Counts[EvRefused] != 1 {
		t.Fatalf("%+v %s %v", f.Handshake, f.State, f.Dirs[ToClient].Counts)
	}
}

func TestWindowScaling(t *testing.T) {
	c := newConv(t)
	c.cscale, c.sscale = 7, 2
	c.handshake()
	c.srvData(50, 0, 1000)
	c.cliAck(51, 1000, 100)
	f := c.flow()
	if got := f.Dirs[ToServer].Window; got != 100<<7 {
		t.Fatalf("client window %d", got)
	}
	// Only one side offering the option: no scaling.
	c = newConv(t)
	c.cscale = 7
	c.handshake()
	c.cliAck(51, 0, 100)
	if got := c.flow().Dirs[ToServer].Window; got != 100 {
		t.Fatalf("unscaled window %d", got)
	}
}

func TestFastRetransmitAfterLoss(t *testing.T) {
	c := newConv(t)
	c.handshake()
	// Segment 2 (offset 1000) never reaches the capture point.
	c.srvData(50, 0, 1000)
	c.srvData(50.1, 2000, 1000)
	c.srvData(50.2, 3000, 1000)
	c.srvData(50.3, 4000, 1000)
	c.cliAck(50.4, 1000, 60000)
	c.cliAck(50.5, 1000, 60000)
	c.cliAck(50.6, 1000, 60000)
	c.cliAck(50.7, 1000, 60000)
	c.srvData(90, 1000, 1000)
	c.cliAck(90.1, 5000, 60000)
	f := c.flow()
	d := f.Dirs[ToClient]
	if d.Counts[EvLost] != 1 || d.Counts[EvFastRetransmit] != 1 || f.Dirs[ToServer].Counts[EvDupACK] != 3 {
		t.Fatalf("server %v client %v", d.Counts, f.Dirs[ToServer].Counts)
	}
	if d.Unique != 5000 || d.Bytes != 5000 {
		t.Fatalf("unique %d bytes %d", d.Unique, d.Bytes)
	}
}

func TestRTOAndSpurious(t *testing.T) {
	c := newConv(t)
	c.handshake()
	c.srvData(50, 0, 1000)
	c.srvData(450, 0, 1000) // nothing heard for 400 ms: timeout
	c.cliAck(451, 1000, 60000)
	c.srvData(460, 0, 1000) // already acknowledged
	f := c.flow()
	d := f.Dirs[ToClient]
	if d.Counts[EvRTO] != 1 || d.Counts[EvSpurious] != 1 {
		t.Fatalf("%v", d.Counts)
	}
	if f.Stalls != 0 {
		// The gap is 400 ms, under the 500 ms floor.
		t.Fatalf("stalls %d", f.Stalls)
	}
}

func TestOutOfOrder(t *testing.T) {
	c := newConv(t)
	c.handshake()
	c.srvData(50, 0, 1000)
	c.srvData(50.2, 2000, 1000)
	c.srvData(50.4, 1000, 1000)
	d := c.flow().Dirs[ToClient]
	if d.Counts[EvLost] != 1 || d.Counts[EvOutOfOrder] != 1 || d.Counts[EvRetransmit] != 0 {
		t.Fatalf("%v", d.Counts)
	}
}

func TestZeroWindowAndProbe(t *testing.T) {
	c := newConv(t)
	c.handshake()
	c.srvData(50, 0, 1000)
	c.cliAck(51, 1000, 0)
	c.srvData(300, 1000, 1) // probe
	c.cliAck(301, 1000, 0)
	c.cliAck(2051, 1000, 30000)
	f := c.flow()
	cd, sd := f.Dirs[ToServer], f.Dirs[ToClient]
	if cd.Counts[EvZeroWindow] != 1 || cd.Counts[EvWindowOpen] != 1 || cd.ZeroWindowTime != 2*time.Second {
		t.Fatalf("client %v %v", cd.Counts, cd.ZeroWindowTime)
	}
	if sd.Counts[EvProbe] != 1 || sd.Counts[EvRetransmit] != 0 {
		t.Fatalf("server %v", sd.Counts)
	}
}

func TestWindowFullAndFlight(t *testing.T) {
	c := newConv(t)
	c.handshake()
	// The server learns of the small window one server round trip later.
	c.cliAck(42, 0, 3000)
	c.srvData(90, 0, 1000)
	c.srvData(90.1, 1000, 1000)
	c.srvData(90.2, 2000, 1000)
	d := c.flow().Dirs[ToClient]
	if d.Counts[EvWindowFull] != 1 || d.MaxFlight != 3000 || d.InitialWindow != 3000 {
		t.Fatalf("%v flight %d iw %d", d.Counts, d.MaxFlight, d.InitialWindow)
	}
}

func TestRTTSamplesFollowKarn(t *testing.T) {
	c := newConv(t)
	c.handshake()
	// Client data acknowledged by the server one path later.
	c.at(60).send(true, c.cisn+1, c.sisn+1, decode.ACK|decode.PSH, 200, 65535, decode.Options{WScale: -1})
	c.at(100).send(false, c.sisn+1, c.cisn+201, decode.ACK, 0, 65535, decode.Options{WScale: -1})
	// A retransmitted request gives no sample.
	c.at(200).send(true, c.cisn+201, c.sisn+1, decode.ACK|decode.PSH, 100, 65535, decode.Options{WScale: -1})
	c.at(600).send(true, c.cisn+201, c.sisn+1, decode.ACK|decode.PSH, 100, 65535, decode.Options{WScale: -1})
	c.at(640).send(false, c.sisn+1, c.cisn+301, decode.ACK, 0, 65535, decode.Options{WScale: -1})
	pts := c.flow().Dirs[ToServer].RTT.Points()
	if len(pts) != 1 || pts[0].RTT != 40*time.Millisecond {
		t.Fatalf("samples %+v", pts)
	}
}

func TestStall(t *testing.T) {
	c := newConv(t)
	c.handshake()
	c.cliAck(42, 0, 60000)
	c.srvData(50, 0, 1000)
	c.srvData(1550, 0, 1000)
	f := c.flow()
	if f.Stalls != 1 || f.StallTime != 1500*time.Millisecond || f.Dirs[ToClient].Counts[EvStall] != 1 {
		t.Fatalf("stalls %d %v %v", f.Stalls, f.StallTime, f.Dirs[ToClient].Counts)
	}
}

func TestKeepAliveIsNotRetransmission(t *testing.T) {
	c := newConv(t)
	c.handshake()
	c.srvData(50, 0, 1000)
	c.cliAck(51, 1000, 60000)
	c.srvData(5000, 999, 1)
	d := c.flow().Dirs[ToClient]
	if d.Counts[EvKeepAlive] != 1 || d.Counts[EvRetransmit]+d.Counts[EvRTO]+d.Counts[EvSpurious] != 0 {
		t.Fatalf("%v", d.Counts)
	}
}

func TestCloseAndPortReuse(t *testing.T) {
	c := newConv(t)
	c.handshake()
	c.at(60).send(true, c.cisn+1, c.sisn+1, decode.FIN|decode.ACK, 0, 1000, decode.Options{WScale: -1})
	c.at(100).send(false, c.sisn+1, c.cisn+2, decode.FIN|decode.ACK, 0, 1000, decode.Options{WScale: -1})
	if c.e.Flows()[0].State != StateClosed {
		t.Fatalf("state %s", c.e.Flows()[0].State)
	}
	c.cisn = 90000
	c.handshake()
	if n := len(c.e.Flows()); n != 2 {
		t.Fatalf("want a second flow, got %d", n)
	}
}

func TestMidstreamGuessesServerByPort(t *testing.T) {
	c := newConv(t)
	c.srvData(0, 0, 100)
	f := c.flow()
	if !f.Midstream || f.Server != srv.String() || f.State != StateMidstream {
		t.Fatalf("%+v", f)
	}
}

func TestSequenceWrap(t *testing.T) {
	c := newConv(t)
	c.sisn = 0xffffffff - 1500
	c.handshake()
	c.srvData(50, 0, 1000)
	c.srvData(50.1, 1000, 1000) // crosses zero
	c.cliAck(51, 2000, 60000)
	d := c.flow().Dirs[ToClient]
	if d.Unique != 2000 || d.Counts[EvRetransmit]+d.Counts[EvLost]+d.Counts[EvOutOfOrder]+d.Counts[EvSpurious] != 0 {
		t.Fatalf("unique %d counts %v", d.Unique, d.Counts)
	}
}

func TestRampTime(t *testing.T) {
	c := newConv(t)
	c.handshake()
	off := 0
	ms := 50.0
	for round := 1; round <= 4; round++ {
		for range round * 2 {
			c.srvData(ms, off, 1000)
			off += 1000
		}
		ms += 40
		c.cliAck(ms, off, 60000)
		ms += 0.1
	}
	f := c.flow()
	d := f.Dirs[ToClient]
	if !d.Estimated || d.MaxFlight < 8000 || d.RampTime < 100*time.Millisecond {
		t.Fatalf("flight %d ramp %v", d.MaxFlight, d.RampTime)
	}
}

func TestMaxFlowsAndSkip(t *testing.T) {
	e := New(Config{MaxFlows: 1})
	p := decode.Packet{Src: cli.Addr(), Dst: srv.Addr()}
	p.TCP.SrcPort, p.TCP.DstPort = 1, 2
	e.Feed(t0, p)
	p.TCP.SrcPort = 3
	e.Feed(t0, p)
	e.Skip(time.Time{})
	s := e.Stats()
	if len(e.Flows()) != 1 || s.FlowsDropped != 1 || s.Skipped != 1 || s.Packets != 3 || !s.Last.Equal(t0) {
		t.Fatalf("%+v", s)
	}
	if e.Flow(1) == nil || e.Flow(2) != nil || e.Flow(0) != nil {
		t.Fatal("Flow lookup")
	}
}

func TestSeriesThins(t *testing.T) {
	s := newSeries[int](10)
	for i := range 1000 {
		s.add(i)
	}
	pts := s.Points()
	if len(pts) >= 10 || len(pts) < 4 {
		t.Fatalf("kept %d", len(pts))
	}
	for i := 1; i < len(pts); i++ {
		if pts[i] <= pts[i-1] {
			t.Fatal("not increasing")
		}
	}
}

func TestThroughputWidens(t *testing.T) {
	var tp throughput
	tp.add(0, 10)
	tp.add(50*time.Millisecond, 5)
	tp.add(time.Hour, 7)
	if len(tp.buckets) > maxBuckets || tp.width <= 100*time.Millisecond {
		t.Fatalf("buckets %d width %v", len(tp.buckets), tp.width)
	}
	var sum int64
	for _, b := range tp.buckets {
		sum += b
	}
	if sum != 22 || tp.buckets[0] != 15 {
		t.Fatalf("sum %d first %d", sum, tp.buckets[0])
	}
}

func TestCloneIsIndependent(t *testing.T) {
	c := newConv(t)
	c.handshake()
	c.srvData(50, 0, 1000)
	f := c.e.Flows()[0]
	cl := f.Clone()
	c.srvData(60, 1000, 1000)
	c.srvData(70, 0, 1000)
	if cl.Dirs[ToClient].Unique != 1000 || len(cl.Dirs[ToClient].Segs.Points()) != 1 || len(cl.Events) != len(cl.Events[:2]) {
		t.Fatalf("clone changed: %+v", cl.Dirs[ToClient])
	}
	if f.Dirs[ToClient].Unique != 2000 || cl.Dirs[ToClient].Counts[EvRetransmit]+cl.Dirs[ToClient].Counts[EvRTO] != 0 {
		t.Fatal("original not updated or clone counts shared")
	}
}
