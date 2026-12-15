package capture

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/decode"
	"github.com/betulaydurmuss/tidewire/internal/demo"
	"github.com/betulaydurmuss/tidewire/internal/flow"
	"github.com/betulaydurmuss/tidewire/internal/pcap"
)

func demoFile(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestReadFromAndView(t *testing.T) {
	s := NewSet()
	c := s.Add("demo.pcap", "demo.pcap", flow.Config{})
	if err := c.ReadFrom(context.Background(), demoFile(t)); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	if v.Info.Format != "pcap" || v.Info.Link != "ethernet" || v.Info.Flows == 0 || len(v.Rows) != v.Info.Flows {
		t.Fatalf("info %+v rows %d", v.Info, len(v.Rows))
	}
	if v.Summary.Flows != v.Info.Flows || len(v.Throughput.Buckets) == 0 || v.Throughput.Width == 0 {
		t.Fatalf("summary %+v", v.Summary)
	}
	again := c.View()
	if again.Info.Version != v.Info.Version || &again.Rows[0] != &v.Rows[0] {
		t.Fatal("view not cached between calls")
	}
	d, ok := c.Detail(v.Rows[0].ID)
	if !ok || d.Flow.ID != v.Rows[0].ID || len(d.Series[1].Segs) == 0 || len(d.Series[0].Acks) == 0 {
		t.Fatalf("detail %+v", d.Row)
	}
	if _, ok := c.Detail(9999); ok {
		t.Fatal("detail for a missing flow")
	}
	if s.Get(c.Info().ID) != c || s.Get("nope") != nil || len(s.Infos()) != 1 {
		t.Fatal("set lookup")
	}
}

func TestSkippedFramesAreCounted(t *testing.T) {
	c := New("1", "x", "x", flow.Config{})
	frame := decode.Build(decode.Segment{
		Src: netip.MustParseAddrPort("192.0.2.1:1000"), Dst: netip.MustParseAddrPort("192.0.2.2:80"),
		Flags: decode.SYN, Opt: decode.Options{WScale: -1},
	})
	udp := append([]byte{}, frame...)
	udp[14+9] = 17
	c.Add(pcap.Packet{Time: time.Unix(1, 0), Data: frame, Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(2, 0), Data: udp, Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(3, 0), Data: frame[:20], Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(4, 0), Data: frame, Link: pcap.LinkType(999)})
	in := c.Info()
	if in.Flows != 1 || in.Skipped["not-tcp"] != 1 || in.Skipped["truncated"] != 1 || in.Skipped["link-type"] != 1 || in.Stats.Packets != 4 {
		t.Fatalf("%+v", in)
	}
}

func TestReadFromBadInput(t *testing.T) {
	c := New("1", "x", "x", flow.Config{})
	if err := c.ReadFrom(context.Background(), bytes.NewReader([]byte("not a capture at all, sorry"))); err == nil {
		t.Fatal("want an error")
	}
	// A cut-off file keeps what was read and reports the cut.
	full := demoFile(t).Bytes()
	c = New("2", "x", "x", flow.Config{})
	if err := c.ReadFrom(context.Background(), bytes.NewReader(full[:len(full)/2])); err == nil {
		t.Fatal("want a truncation error")
	}
	if c.Info().Stats.Packets == 0 {
		t.Fatal("packets before the cut were lost")
	}
	c.SetError(context.Canceled)
	c.SetLive(true)
	if in := c.Info(); in.Error == "" || !in.Live {
		t.Fatalf("%+v", in)
	}
}

func TestSubscribeCoalesces(t *testing.T) {
	s := NewSet()
	ch, stop := s.Subscribe()
	defer stop()
	c := s.Add("a", "a", flow.Config{})
	for range 10 {
		c.SetLive(true)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no change signal")
	}
	select {
	case <-ch:
		t.Fatal("signals were not coalesced")
	default:
	}
	stop()
	c.SetLive(false)
	select {
	case <-ch:
		t.Fatal("signal after stop")
	default:
	}
}

func TestConcurrentReaders(t *testing.T) {
	s := NewSet()
	c := s.Add("live", "demo", flow.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		demo.Replay(ctx, 200, c.Add)
	}()
	deadline := time.After(3 * time.Second)
	for i := 0; ; i++ {
		v := c.View()
		if len(v.Rows) > 0 {
			c.Detail(v.Rows[0].ID)
		}
		_ = s.Infos()
		select {
		case <-deadline:
			cancel()
			<-done
			return
		case <-done:
			return
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
}
