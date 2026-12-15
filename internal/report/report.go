// Package report prints a capture's assessment as a table for a terminal,
// as JSON for other programs, or as Markdown for a ticket or a wiki page.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/analyze"
	"github.com/betulaydurmuss/tidewire/internal/capture"
	"github.com/betulaydurmuss/tidewire/internal/flow"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

// Options select what to print.
type Options struct {
	Format string
	// MinGrade hides flows graded better than this letter ("A" shows all).
	MinGrade string
	// Sort is score (worst first, the default), start, bytes or rtt.
	Sort string
	// Limit caps the number of flows listed; 0 lists all.
	Limit int
}

// Capture writes the assessment of a whole capture.
func Capture(w io.Writer, v capture.View, o Options) error {
	idx := pick(v, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, v, idx)
	case Markdown:
		return writeMarkdown(w, v, idx)
	case Table, "":
		return writeTable(w, v, idx)
	}
	return fmt.Errorf("format %q: want table, json or markdown", o.Format)
}

// pick returns the indexes of the rows to show, in order.
func pick(v capture.View, o Options) []int {
	var idx []int
	for i, r := range v.Rows {
		if o.MinGrade != "" && r.Grade < o.MinGrade {
			continue
		}
		idx = append(idx, i)
	}
	less := func(a, b analyze.Row) bool {
		if a.Score != b.Score {
			return a.Score < b.Score
		}
		return a.Start < b.Start
	}
	switch o.Sort {
	case "start":
		less = func(a, b analyze.Row) bool { return a.Start < b.Start }
	case "bytes":
		less = func(a, b analyze.Row) bool { return a.BytesUp+a.BytesDown > b.BytesUp+b.BytesDown }
	case "rtt":
		less = func(a, b analyze.Row) bool { return a.RTT > b.RTT }
	}
	sort.SliceStable(idx, func(i, j int) bool { return less(v.Rows[idx[i]], v.Rows[idx[j]]) })
	if o.Limit > 0 && len(idx) > o.Limit {
		idx = idx[:o.Limit]
	}
	return idx
}

type jsonFlow struct {
	analyze.Row
	Findings []analyze.Finding `json:"findings"`
}

func writeJSON(w io.Writer, v capture.View, idx []int) error {
	out := struct {
		Capture capture.Info    `json:"capture"`
		Summary analyze.Summary `json:"summary"`
		Flows   []jsonFlow      `json:"flows"`
	}{v.Info, v.Summary, []jsonFlow{}}
	for _, i := range idx {
		out.Flows = append(out.Flows, jsonFlow{v.Rows[i], findings(v, i)})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func findings(v capture.View, i int) []analyze.Finding {
	if i < len(v.Results) && v.Results[i].Findings != nil {
		return v.Results[i].Findings
	}
	return []analyze.Finding{}
}

func headline(v capture.View) []string {
	in, s := v.Info, v.Summary
	return []string{
		fmt.Sprintf("%s  %s/%s  %d flows  %d packets (%d not TCP)  %s", in.Name, in.Format, in.Link, s.Flows, in.Stats.Packets, in.Stats.Skipped, Dur(s.Duration)),
		fmt.Sprintf("median handshake %s  retransmitted segments %d  window closed %s  findings: %d bad, %d warn, %d info",
			Dur(s.MedianRTT), s.Repeats, Dur(s.ZeroWindow), s.Findings[analyze.Bad], s.Findings[analyze.Warn], s.Findings[analyze.Info]),
	}
}

func writeTable(w io.Writer, v capture.View, idx []int) error {
	var b strings.Builder
	for _, l := range headline(v) {
		b.WriteString(l + "\n")
	}
	b.WriteString("\n")
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "GRADE\tID\tCLIENT\tSERVER\tSTATE\tDURATION\tDOWN\tUP\tGOODPUT\tRTT\tREXMIT\tLIMITER")
	for _, i := range idx {
		r := v.Rows[i]
		fmt.Fprintf(tw, "%s %3d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			r.Grade, r.Score, r.ID, r.Client, r.Server, r.State, Dur(r.Duration), Size(r.BytesDown), Size(r.BytesUp),
			Rate(r.Goodput), Dur(r.RTT), r.Repeats, r.Limiter)
	}
	_ = tw.Flush()
	listed := false
	for _, i := range idx {
		fs := findings(v, i)
		if len(fs) == 0 {
			continue
		}
		if !listed {
			b.WriteString("\nFINDINGS\n")
			listed = true
		}
		r := v.Rows[i]
		fmt.Fprintf(&b, "\n#%d %s -> %s  (%s)\n", r.ID, r.Client, r.Server, limiterNote(v, i))
		for _, f := range fs {
			fmt.Fprintf(&b, "  %-4s  %s. %s\n", f.Severity, f.Title, f.Detail)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func limiterNote(v capture.View, i int) string {
	if i < len(v.Results) {
		return v.Results[i].Limiter + ": " + v.Results[i].LimiterNote
	}
	return v.Rows[i].Limiter
}

func writeMarkdown(w io.Writer, v capture.View, idx []int) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# TCP behaviour: %s\n\n", v.Info.Name)
	for _, l := range headline(v) {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	b.WriteString("\n| Grade | Flow | Client | Server | Duration | Down | Up | Goodput | RTT | Retransmits | Limiter |\n")
	b.WriteString("|---|--:|---|---|--:|--:|--:|--:|--:|--:|---|\n")
	for _, i := range idx {
		r := v.Rows[i]
		fmt.Fprintf(&b, "| %s (%d) | %d | `%s` | `%s` | %s | %s | %s | %s | %s | %d | %s |\n",
			r.Grade, r.Score, r.ID, r.Client, r.Server, Dur(r.Duration), Size(r.BytesDown), Size(r.BytesUp), Rate(r.Goodput), Dur(r.RTT), r.Repeats, r.Limiter)
	}
	for _, i := range idx {
		fs := findings(v, i)
		if len(fs) == 0 {
			continue
		}
		r := v.Rows[i]
		fmt.Fprintf(&b, "\n## Flow %d: `%s` to `%s`\n\n%s\n\n", r.ID, r.Client, r.Server, limiterNote(v, i))
		for _, f := range fs {
			fmt.Fprintf(&b, "- **%s** %s. %s\n", f.Severity, f.Title, f.Detail)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Flow writes one flow in full: handshake, both directions and the events.
func Flow(w io.Writer, d capture.Detail, format string, maxEvents int) error {
	switch format {
	case JSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	case Table, "", Markdown:
	default:
		return fmt.Errorf("format %q: want table, json or markdown", format)
	}
	f, r := d.Flow, d.Result
	var b strings.Builder
	fmt.Fprintf(&b, "flow %d  %s -> %s  %s  grade %s (%d)\n", f.ID, f.Client, f.Server, f.State, r.Grade, r.Score)
	fmt.Fprintf(&b, "limiter: %s. %s\n\n", r.Limiter, r.LimiterNote)
	hs := f.Handshake
	if hs.SawSYN || hs.SawSYNACK {
		fmt.Fprintf(&b, "handshake: SYN->SYN/ACK %s, SYN/ACK->ACK %s, SYN retries %d\n\n", Dur(hs.ServerRTT), Dur(hs.ClientRTT), hs.SYNRetries)
	}
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\tclient -> server\tserver -> client")
	row := func(name string, fn func(*flow.Dir) string) {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", name, fn(f.Dirs[0]), fn(f.Dirs[1]))
	}
	row("packets", func(d *flow.Dir) string { return fmt.Sprint(d.Packets) })
	row("data", func(d *flow.Dir) string { return Size(d.Unique) })
	row("on the wire", func(d *flow.Dir) string { return Size(d.Bytes) })
	row("mss / wscale", func(d *flow.Dir) string { return fmt.Sprintf("%d / %d", d.MSS, d.WScale) })
	row("max window", func(d *flow.Dir) string { return Size(d.MaxWindow) })
	row("max in flight", func(d *flow.Dir) string {
		s := Size(d.MaxFlight)
		if d.Estimated {
			s += " (estimated)"
		}
		return s
	})
	row("ramp to peak", func(d *flow.Dir) string { return Dur(d.RampTime) })
	row("window closed", func(d *flow.Dir) string { return Dur(d.ZeroWindowTime) })
	for _, k := range []string{flow.EvFastRetransmit, flow.EvRTO, flow.EvRetransmit, flow.EvSpurious, flow.EvOutOfOrder, flow.EvLost, flow.EvDupACK, flow.EvZeroWindow, flow.EvWindowFull} {
		row(k, func(d *flow.Dir) string { return fmt.Sprint(d.Counts[k]) })
	}
	_ = tw.Flush()
	if len(r.Findings) > 0 {
		b.WriteString("\nfindings\n")
		for _, fd := range r.Findings {
			fmt.Fprintf(&b, "  %-4s  %s. %s\n", fd.Severity, fd.Title, fd.Detail)
		}
	}
	evs := f.Events
	if maxEvents > 0 && len(evs) > maxEvents {
		evs = evs[:maxEvents]
	}
	if len(evs) > 0 {
		b.WriteString("\nevents\n")
		for _, e := range evs {
			dir := "c>s"
			if e.Dir == flow.ToClient {
				dir = "s>c"
			}
			extra := ""
			if e.Len > 0 {
				extra = fmt.Sprintf(" seq %d len %d", e.Seq, e.Len)
			}
			if e.Dur > 0 {
				extra += " for " + Dur(e.Dur)
			}
			fmt.Fprintf(&b, "  %10s  %s  %s%s\n", Dur(e.At), dir, e.Kind, extra)
		}
		if n := len(f.Events) - len(evs) + f.Dropped; n > 0 {
			fmt.Fprintf(&b, "  ... and %d more\n", n)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Dur formats a duration for people.
func Dur(d time.Duration) string {
	switch {
	case d == 0:
		return "-"
	case d >= time.Minute:
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	case d >= 10*time.Second:
		return fmt.Sprintf("%.0fs", d.Seconds())
	case d >= time.Second:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d >= 10*time.Millisecond:
		return fmt.Sprintf("%.0fms", float64(d)/1e6)
	}
	return fmt.Sprintf("%.1fms", float64(d)/1e6)
}

// Size formats a byte count.
func Size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// Rate formats bits per second.
func Rate(bps float64) string {
	switch {
	case bps <= 0:
		return "-"
	case bps >= 1e9:
		return fmt.Sprintf("%.1f Gbit/s", bps/1e9)
	case bps >= 1e6:
		return fmt.Sprintf("%.1f Mbit/s", bps/1e6)
	case bps >= 1e3:
		return fmt.Sprintf("%.0f kbit/s", bps/1e3)
	}
	return fmt.Sprintf("%.0f bit/s", bps)
}
