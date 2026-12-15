package demo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/analyze"
	"github.com/betulaydurmuss/tidewire/internal/decode"
	"github.com/betulaydurmuss/tidewire/internal/flow"
	"github.com/betulaydurmuss/tidewire/internal/pcap"
)

// assess runs the whole demo capture through the pipeline.
func assess(t *testing.T) (*flow.Engine, map[string]analyze.Result) {
	t.Helper()
	var buf bytes.Buffer
	n, err := WritePcap(&buf)
	if err != nil || n == 0 {
		t.Fatalf("write: %d %v", n, err)
	}
	r, err := pcap.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	e := flow.New(flow.Config{})
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		d, err := decode.Decode(p.Link, p.Data)
		if err != nil {
			t.Fatal(err)
		}
		e.Feed(p.Time, d)
	}
	out := map[string]analyze.Result{}
	for _, f := range e.Flows() {
		f.Finish()
		out[f.Client] = analyze.Assess(f)
		if testing.Verbose() {
			res := out[f.Client]
			t.Logf("%-24s %-22s %-11s %3d %s %-12s up=%d down=%d %v", f.Client, f.Server, f.State, res.Score, res.Grade, res.Limiter, f.Dirs[0].Unique, f.Dirs[1].Unique, f.Dirs[1].Counts)
		}
	}
	return e, out
}

func TestScenariosShowWhatTheyShould(t *testing.T) {
	e, res := assess(t)
	if got, want := len(e.Flows()), len(scenarios()); got != want {
		t.Fatalf("flows %d, want %d", got, want)
	}
	want := map[string]string{
		"192.0.2.10:50111": analyze.LimitLoss,
		"192.0.2.10:50112": analyze.LimitReceiver,
		"192.0.2.10:50113": analyze.LimitWindow,
		"192.0.2.10:50114": analyze.LimitHandshake,
	}
	for client, lim := range want {
		if got := res[client].Limiter; got != lim {
			t.Errorf("%s: limiter %s, want %s", client, got, lim)
		}
	}
	if r := res["192.0.2.10:50110"]; r.Grade != "A" {
		t.Errorf("healthy download graded %s: %+v", r.Grade, r.Findings)
	}
	if r := res["192.0.2.10:50115"]; !hasCode(r, "syn-retry") {
		t.Errorf("lost SYNs not reported: %+v", r.Findings)
	}
	if r := res["192.0.2.10:50116"]; !hasCode(r, "reset") {
		t.Errorf("reset not reported: %+v", r.Findings)
	}
	if r := res["192.0.2.10:50117"]; !hasCode(r, "retransmissions") {
		t.Errorf("upload losses not reported: %+v", r.Findings)
	}
	for _, f := range e.Flows() {
		if f.State == flow.StateClosed || f.State == flow.StateRefused || f.State == flow.StateReset {
			continue
		}
		t.Errorf("%s ended %s", f.Client, f.State)
	}
}

func hasCode(r analyze.Result, code string) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestFramesAreOrderedAndStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) || len(a) < 1000 {
		t.Fatalf("frames %d %d", len(a), len(b))
	}
	for i := range a {
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatal("not in time order")
		}
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatal("two runs differ")
		}
	}
}

func TestReplayStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan struct{})
	done := make(chan int)
	go func() {
		n := 0
		Replay(ctx, 1, func(pcap.Packet) {
			if n == 0 {
				close(first)
			}
			n++
		})
		done <- n
	}()
	select {
	case <-first:
	case <-time.After(10 * time.Second):
		t.Fatal("no packet replayed")
	}
	cancel()
	select {
	case n := <-done:
		if n >= len(Frames()) {
			t.Fatalf("replayed all %d frames at real speed", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replay did not stop")
	}
}
