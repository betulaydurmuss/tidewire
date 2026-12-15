// Package analyze turns what the flow engine recorded into findings, a
// health score and the one thing that most held each connection back.
package analyze

import (
	"fmt"
	"sort"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/flow"
)

// Severities, in increasing order.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

func rank(sev string) int {
	switch sev {
	case Bad:
		return 2
	case Warn:
		return 1
	}
	return 0
}

// Limiters: what most held a connection back.
const (
	LimitNone        = "none"
	LimitShort       = "too-short"
	LimitHandshake   = "handshake"
	LimitReset       = "reset"
	LimitReceiver    = "receiver"
	LimitLoss        = "loss"
	LimitWindow      = "window"
	LimitStall       = "stall"
	LimitApplication = "application"
)

// Finding is one observation about a flow.
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	// Dir is the direction of the data concerned, or -1 for the whole flow.
	Dir    int    `json:"dir"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// DirStats are derived figures for the data one side sent.
type DirStats struct {
	Goodput     float64 `json:"goodput"` // bits per second over the data period
	Repeats     int     `json:"repeats"` // retransmitted segments of any kind
	RepeatRate  float64 `json:"repeatRate"`
	ReorderRate float64 `json:"reorderRate"`
}

// Result is the assessment of one flow.
type Result struct {
	Score       int         `json:"score"`
	Grade       string      `json:"grade"`
	Limiter     string      `json:"limiter"`
	LimiterNote string      `json:"limiterNote"`
	Findings    []Finding   `json:"findings"`
	Dirs        [2]DirStats `json:"dirs"`
}

// Thresholds used by Assess.
const (
	minBulk     = 20 * 1024 // below this a transfer is too short to judge throughput
	smallWindow = 65535
)

// Assess judges one flow. Call flow.Finish first.
func Assess(f *flow.Flow) Result {
	var r Result
	add := func(code, sev string, dir int, title, detail string) {
		r.Findings = append(r.Findings, Finding{code, sev, dir, title, detail})
	}
	dur := f.Duration()
	hs := f.Handshake

	switch {
	case f.State == flow.StateRefused:
		add("refused", Bad, -1, "Connection refused", "The server answered the SYN with a reset: nothing was listening, or a firewall rejected it.")
	case hs.SawSYN && !hs.SawSYNACK:
		add("no-answer", Bad, -1, "No answer to the SYN", fmt.Sprintf("The client sent %d SYN(s) and the capture holds no SYN/ACK.", hs.SYNRetries+1))
	}
	if hs.SYNRetries > 0 && hs.SawSYNACK {
		add("syn-retry", Warn, -1, "SYN had to be sent again", fmt.Sprintf("%d SYN retransmission(s) before the server answered; each one waits a second or more.", hs.SYNRetries))
	}
	if hs.ServerRTT > 300*time.Millisecond {
		add("slow-handshake", Warn, -1, "Slow handshake", fmt.Sprintf("SYN to SYN/ACK took %s.", ms(hs.ServerRTT)))
	}
	if f.Midstream {
		add("midstream", Info, -1, "Handshake not captured", "The capture began mid-connection: window scaling and options are unknown, so windows may read small.")
	}
	if f.State == flow.StateReset && (f.Dirs[0].HasData || f.Dirs[1].HasData) {
		add("reset", Warn, -1, "Connection reset", "A reset ended the connection instead of an orderly close.")
	}
	if f.Stalls > 0 {
		sev := Warn
		if dur > 0 && f.StallTime*5 > dur {
			sev = Bad
		}
		add("stall", sev, -1, "Connection stalled", fmt.Sprintf("%d stall(s) with data outstanding, %s in all.", f.Stalls, ms(f.StallTime)))
	}

	srtt := hs.ServerRTT + hs.ClientRTT
	for i, d := range f.Dirs {
		o := f.Dirs[1-i]
		ds := &r.Dirs[i]
		if !d.HasData {
			continue
		}
		c := d.Counts
		ds.Repeats = c[flow.EvRetransmit] + c[flow.EvFastRetransmit] + c[flow.EvRTO] + c[flow.EvSpurious]
		if d.DataPackets > 0 {
			ds.RepeatRate = float64(ds.Repeats) / float64(d.DataPackets)
			ds.ReorderRate = float64(c[flow.EvOutOfOrder]) / float64(d.DataPackets)
		}
		if span := d.LastData - d.FirstData; span > 0 {
			ds.Goodput = float64(d.Unique*8) / span.Seconds()
		}
		who := side(i)
		if ds.Repeats > 0 {
			sev := Info
			switch {
			case ds.RepeatRate > 0.05:
				sev = Bad
			case ds.RepeatRate > 0.01:
				sev = Warn
			}
			add("retransmissions", sev, i, fmt.Sprintf("Retransmissions from the %s", who),
				fmt.Sprintf("%d of %d data segments (%.1f%%) were sent again: %d fast, %d after a timeout, %d spurious, %d other.",
					ds.Repeats, d.DataPackets, ds.RepeatRate*100, c[flow.EvFastRetransmit], c[flow.EvRTO], c[flow.EvSpurious], c[flow.EvRetransmit]))
		}
		if n := c[flow.EvRTO]; n > 0 {
			sev := Warn
			if n >= 3 {
				sev = Bad
			}
			add("rto", sev, i, "Retransmission timeouts", fmt.Sprintf("The %s waited for its timer %d time(s); each wait is at least 200 ms of silence.", who, n))
		}
		if n := c[flow.EvLost]; n > 0 {
			add("not-captured", Info, i, "Segments lost before the capture point", fmt.Sprintf("%d gap(s) in the %s's sequence space: the data was dropped on the way to the capture point.", n, who))
		}
		if ds.ReorderRate > 0.01 {
			add("reordering", Warn, i, "Reordering", fmt.Sprintf("%.1f%% of the %s's segments arrived out of order.", ds.ReorderRate*100, who))
		}
		if ds.Repeats > 0 && (!d.SACK || !o.SACK) && !f.Midstream {
			add("no-sack", Info, i, "SACK not in use", "Without selective acknowledgement a loss is repaired one round trip at a time.")
		}
		if o.ZeroWindowTime > 0 {
			sev := Warn
			if dur > 0 && o.ZeroWindowTime*10 > dur {
				sev = Bad
			}
			add("zero-window", sev, i, fmt.Sprintf("The %s closed its window", side(1-i)),
				fmt.Sprintf("The receiver had no room for %s in all (%d time(s)): it read the data slower than it arrived.", ms(o.ZeroWindowTime), o.Counts[flow.EvZeroWindow]))
		}
		if n := c[flow.EvWindowFull]; n >= 3 {
			add("window-full", Warn, i, "Sender filled the receive window", fmt.Sprintf("The %s had a full window outstanding %d time(s) and had to wait for acknowledgements.", who, n))
		}
		if d.Unique >= 1<<20 && !f.Midstream && (d.WScale < 0 || o.WScale < 0) && o.MaxWindow <= smallWindow && srtt >= 50*time.Millisecond {
			limit := float64(o.MaxWindow*8) / srtt.Seconds()
			add("no-window-scaling", Warn, i, "Window scaling off",
				fmt.Sprintf("Without window scaling the receive window stays at %s, which caps this %s path at %s.", size(o.MaxWindow), ms(srtt), rate(limit)))
		}
		if d.MSS > 0 && d.MSS < 1200 {
			add("small-mss", Info, i, "Small segment size", fmt.Sprintf("The %s announced an MSS of %d bytes; more segments carry the same data.", who, d.MSS))
		}
	}

	sort.SliceStable(r.Findings, func(a, b int) bool { return rank(r.Findings[a].Severity) > rank(r.Findings[b].Severity) })
	r.Score = 100
	for _, fd := range r.Findings {
		switch fd.Severity {
		case Bad:
			r.Score -= 30
		case Warn:
			r.Score -= 12
		}
	}
	r.Score = max(r.Score, 0)
	r.Grade = grade(r.Score)
	r.Limiter, r.LimiterNote = limiter(f, r)
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	return r
}

func has(r Result, code string) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func limiter(f *flow.Flow, r Result) (string, string) {
	switch {
	case has(r, "refused") || has(r, "no-answer"):
		return LimitHandshake, "The connection never opened."
	case has(r, "zero-window"):
		return LimitReceiver, "The receiving application read too slowly and closed the window."
	case has(r, "rto") || r.Dirs[0].RepeatRate > 0.01 || r.Dirs[1].RepeatRate > 0.01:
		return LimitLoss, "Packet loss forced retransmissions and cut the sending rate."
	case has(r, "no-window-scaling") || has(r, "window-full"):
		return LimitWindow, "The receive window, not the network, set the pace."
	case has(r, "syn-retry") || has(r, "slow-handshake"):
		return LimitHandshake, fmt.Sprintf("Opening the connection took %s.", ms(f.Handshake.ACK-firstSYN(f)))
	case has(r, "stall"):
		return LimitStall, "The connection went quiet with data outstanding."
	case has(r, "reset"):
		return LimitReset, "A reset cut the connection short."
	}
	bulk := max(f.Dirs[0].Unique, f.Dirs[1].Unique)
	if bulk < minBulk {
		return LimitShort, "Too little data moved to say what limited it."
	}
	for _, d := range f.Dirs {
		if d.Unique == bulk && d.InitialWindow > 0 && d.MaxFlight <= d.InitialWindow && bulk > 10*d.InitialWindow {
			return LimitApplication, "The sender never had more than its first flight outstanding: it sent in small bursts."
		}
	}
	return LimitNone, "Nothing in the capture held it back beyond the path itself."
}

// firstSYN is when the first SYN was sent: retries are a second apart and
// more, and the handshake keeps only the last one.
func firstSYN(f *flow.Flow) time.Duration {
	for _, e := range f.Events {
		if e.Kind == flow.EvSYN {
			return e.At
		}
	}
	return f.Handshake.SYN
}

func grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 76:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	}
	return "F"
}

func side(dir int) string {
	if dir == flow.ToServer {
		return "client"
	}
	return "server"
}

func ms(d time.Duration) string {
	switch {
	case d >= 10*time.Second:
		return fmt.Sprintf("%.0f s", d.Seconds())
	case d >= time.Second:
		return fmt.Sprintf("%.1f s", d.Seconds())
	case d >= 10*time.Millisecond:
		return fmt.Sprintf("%.0f ms", float64(d)/1e6)
	}
	return fmt.Sprintf("%.1f ms", float64(d)/1e6)
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func rate(bps float64) string {
	switch {
	case bps >= 1e9:
		return fmt.Sprintf("%.1f Gbit/s", bps/1e9)
	case bps >= 1e6:
		return fmt.Sprintf("%.1f Mbit/s", bps/1e6)
	case bps >= 1e3:
		return fmt.Sprintf("%.0f kbit/s", bps/1e3)
	}
	return fmt.Sprintf("%.0f bit/s", bps)
}
