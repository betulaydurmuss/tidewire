package report

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/capture"
	"github.com/betulaydurmuss/tidewire/internal/demo"
	"github.com/betulaydurmuss/tidewire/internal/flow"
)

var (
	once sync.Once
	view capture.View
	cap1 *capture.Capture
)

func demoView(t *testing.T) (capture.View, *capture.Capture) {
	t.Helper()
	once.Do(func() {
		var buf bytes.Buffer
		if _, err := demo.WritePcap(&buf); err != nil {
			t.Fatal(err)
		}
		cap1 = capture.New("1", "demo.pcap", "demo.pcap", flow.Config{})
		if err := cap1.ReadFrom(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		view = cap1.View()
	})
	return view, cap1
}

func TestTable(t *testing.T) {
	v, _ := demoView(t)
	var out bytes.Buffer
	if err := Capture(&out, v, Options{}); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"demo.pcap  pcap/ethernet", "GRADE", "FINDINGS", "Connection refused", "loss: Packet loss"} {
		if !strings.Contains(s, want) {
			t.Errorf("table lacks %q", want)
		}
	}
	// Worst first: the first data row is not an A.
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "GRADE") {
			if strings.HasPrefix(lines[i+1], "A") {
				t.Errorf("first row is an A: %s", lines[i+1])
			}
			break
		}
	}
}

func TestFiltersAndSort(t *testing.T) {
	v, _ := demoView(t)
	idx := pick(v, Options{MinGrade: "B"})
	for _, i := range idx {
		if v.Rows[i].Grade == "A" {
			t.Fatal("an A passed a B filter")
		}
	}
	if len(idx) == 0 || len(idx) == len(v.Rows) {
		t.Fatalf("filter kept %d of %d", len(idx), len(v.Rows))
	}
	idx = pick(v, Options{Sort: "start", Limit: 3})
	if len(idx) != 3 || v.Rows[idx[0]].Start > v.Rows[idx[1]].Start {
		t.Fatal("start sort or limit")
	}
	idx = pick(v, Options{Sort: "bytes"})
	if a, b := v.Rows[idx[0]], v.Rows[idx[1]]; a.BytesDown+a.BytesUp < b.BytesDown+b.BytesUp {
		t.Fatal("bytes sort")
	}
	idx = pick(v, Options{Sort: "rtt"})
	if v.Rows[idx[0]].RTT < v.Rows[idx[len(idx)-1]].RTT {
		t.Fatal("rtt sort")
	}
}

func TestJSON(t *testing.T) {
	v, _ := demoView(t)
	var out bytes.Buffer
	if err := Capture(&out, v, Options{Format: JSON, Limit: 2}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Capture struct{ Name string }
		Flows   []struct {
			ID       int
			Findings []struct{ Code string }
		}
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Capture.Name != "demo.pcap" || len(got.Flows) != 2 || len(got.Flows[0].Findings) == 0 {
		t.Fatalf("%+v", got)
	}
}

func TestMarkdown(t *testing.T) {
	v, _ := demoView(t)
	var out bytes.Buffer
	if err := Capture(&out, v, Options{Format: Markdown}); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.HasPrefix(s, "# TCP behaviour: demo.pcap") || !strings.Contains(s, "|---|--:|") || !strings.Contains(s, "## Flow ") {
		t.Fatal(s[:200])
	}
	if err := Capture(&out, v, Options{Format: "xml"}); err == nil {
		t.Fatal("want an error for an unknown format")
	}
}

func TestFlowDetail(t *testing.T) {
	v, c := demoView(t)
	d, ok := c.Detail(v.Rows[pick(v, Options{})[0]].ID)
	if !ok {
		t.Fatal("worst flow has no detail")
	}
	var out bytes.Buffer
	if err := Flow(&out, d, Table, 5); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"limiter:", "client -> server", "max in flight", "events"} {
		if !strings.Contains(s, want) {
			t.Errorf("flow lacks %q:\n%s", want, s)
		}
	}
	out.Reset()
	if err := Flow(&out, d, JSON, 0); err != nil || !json.Valid(out.Bytes()) {
		t.Fatal("flow json", err)
	}
	if err := Flow(&out, d, "yaml", 0); err == nil {
		t.Fatal("want an error")
	}
}

func TestUnits(t *testing.T) {
	cases := map[string]string{
		Dur(0): "-", Dur(1500 * time.Microsecond): "1.5ms", Dur(42 * time.Millisecond): "42ms",
		Dur(2500 * time.Millisecond): "2.5s", Dur(12 * time.Second): "12s", Dur(125 * time.Second): "2m05s",
		Size(512): "512 B", Size(2048): "2.0 KiB", Size(3 << 20): "3.0 MiB", Size(5 << 30): "5.0 GiB",
		Rate(0): "-", Rate(500): "500 bit/s", Rate(64e3): "64 kbit/s", Rate(2.5e6): "2.5 Mbit/s", Rate(1e10): "10.0 Gbit/s",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}
