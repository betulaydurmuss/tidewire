package analyze

import (
	"sort"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/flow"
)

// Row is one flow in a listing.
type Row struct {
	ID        int           `json:"id"`
	Client    string        `json:"client"`
	Server    string        `json:"server"`
	Start     time.Duration `json:"start"` // since the capture began
	Duration  time.Duration `json:"duration"`
	State     string        `json:"state"`
	Packets   int           `json:"packets"`
	BytesUp   int64         `json:"bytesUp"`
	BytesDown int64         `json:"bytesDown"`
	RTT       time.Duration `json:"rtt"` // handshake round trip, 0 when unknown
	Repeats   int           `json:"repeats"`
	ZeroWin   time.Duration `json:"zeroWindow"`
	Goodput   float64       `json:"goodput"` // of the busier direction
	Score     int           `json:"score"`
	Grade     string        `json:"grade"`
	Limiter   string        `json:"limiter"`
	Worst     string        `json:"worst"` // title of the most severe finding
	WorstSev  string        `json:"worstSeverity"`
	// Marks place retransmissions, closed windows and resets on the
	// capture's time axis, for the overview lanes.
	Marks []Mark `json:"marks"`
}

// Mark is one event placed on the capture's time axis.
type Mark struct {
	At   time.Duration `json:"at"`
	Dur  time.Duration `json:"dur,omitempty"`
	Kind string        `json:"kind"`
}

// markKinds are the events worth drawing on the overview lanes.
var markKinds = map[string]string{
	flow.EvRetransmit:     "retransmit",
	flow.EvFastRetransmit: "retransmit",
	flow.EvRTO:            "rto",
	flow.EvSpurious:       "retransmit",
	flow.EvWindowOpen:     "zero-window",
	flow.EvReset:          "reset",
	flow.EvRefused:        "reset",
	flow.EvStall:          "stall",
	flow.EvSYNRetry:       "retransmit",
}

const maxMarks = 200

// RowOf summarises a flow assessed as r; start is the capture's first packet.
func RowOf(f *flow.Flow, r Result, start time.Time) Row {
	off := f.First.Sub(start)
	row := Row{
		ID: f.ID, Client: f.Client, Server: f.Server, Start: off, Duration: f.Duration(),
		State: f.State, Packets: f.Dirs[0].Packets + f.Dirs[1].Packets,
		BytesUp: f.Dirs[0].Unique, BytesDown: f.Dirs[1].Unique,
		RTT:     f.Handshake.ServerRTT + f.Handshake.ClientRTT,
		Repeats: r.Dirs[0].Repeats + r.Dirs[1].Repeats,
		ZeroWin: f.Dirs[0].ZeroWindowTime + f.Dirs[1].ZeroWindowTime,
		Score:   r.Score, Grade: r.Grade, Limiter: r.Limiter, Marks: []Mark{},
	}
	if f.Dirs[1].Unique >= f.Dirs[0].Unique {
		row.Goodput = r.Dirs[1].Goodput
	} else {
		row.Goodput = r.Dirs[0].Goodput
	}
	if len(r.Findings) > 0 {
		row.Worst, row.WorstSev = r.Findings[0].Title, r.Findings[0].Severity
	}
	for _, ev := range f.Events {
		k, ok := markKinds[ev.Kind]
		if !ok || len(row.Marks) >= maxMarks {
			continue
		}
		at := off + ev.At
		dur := ev.Dur
		if ev.Kind == flow.EvWindowOpen {
			at -= dur // drawn from where the window closed
		}
		row.Marks = append(row.Marks, Mark{At: at, Dur: dur, Kind: k})
	}
	return row
}

// Summary describes a whole capture.
type Summary struct {
	Flows      int            `json:"flows"`
	Duration   time.Duration  `json:"duration"`
	Bytes      int64          `json:"bytes"`
	Repeats    int            `json:"repeats"`
	Grades     map[string]int `json:"grades"`
	Limiters   map[string]int `json:"limiters"`
	Findings   map[string]int `json:"findings"` // by severity
	MedianRTT  time.Duration  `json:"medianRtt"`
	ZeroWindow time.Duration  `json:"zeroWindow"`
	Worst      []Row          `json:"worst"`
}

// Summarize builds the capture summary from assessed rows.
func Summarize(rows []Row, results []Result, dur time.Duration) Summary {
	s := Summary{Flows: len(rows), Duration: dur, Grades: map[string]int{}, Limiters: map[string]int{}, Findings: map[string]int{Info: 0, Warn: 0, Bad: 0}}
	var rtts []time.Duration
	for i, row := range rows {
		s.Bytes += row.BytesUp + row.BytesDown
		s.Repeats += row.Repeats
		s.ZeroWindow += row.ZeroWin
		s.Grades[row.Grade]++
		s.Limiters[row.Limiter]++
		if row.RTT > 0 {
			rtts = append(rtts, row.RTT)
		}
		for _, f := range results[i].Findings {
			s.Findings[f.Severity]++
		}
	}
	if len(rtts) > 0 {
		sort.Slice(rtts, func(a, b int) bool { return rtts[a] < rtts[b] })
		s.MedianRTT = rtts[len(rtts)/2]
	}
	worst := append([]Row(nil), rows...)
	sort.SliceStable(worst, func(a, b int) bool { return worst[a].Score < worst[b].Score })
	for _, w := range worst {
		if len(s.Worst) == 5 || w.Score >= 90 {
			break
		}
		s.Worst = append(s.Worst, w)
	}
	if s.Worst == nil {
		s.Worst = []Row{}
	}
	return s
}
