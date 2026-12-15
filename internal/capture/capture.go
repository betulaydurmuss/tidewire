// Package capture ties the pieces together: it reads a capture file or a
// live feed of packets, decodes them, feeds the flow engine and answers
// questions about the result. A Capture is safe for concurrent use; a Set
// holds several and tells listeners when any of them changes.
package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/analyze"
	"github.com/betulaydurmuss/tidewire/internal/decode"
	"github.com/betulaydurmuss/tidewire/internal/flow"
	"github.com/betulaydurmuss/tidewire/internal/pcap"
)

// Info describes a capture.
type Info struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Source  string     `json:"source"`
	Format  string     `json:"format"`
	Link    string     `json:"link"`
	Live    bool       `json:"live"`
	Error   string     `json:"error,omitempty"`
	Version uint64     `json:"version"`
	Stats   flow.Stats `json:"stats"`
	Flows   int        `json:"flows"`
	// Skipped counts frames that were not TCP, by reason.
	Skipped map[string]int `json:"skipped"`
	Loaded  time.Time      `json:"loaded"`
}

// Throughput is payload bytes per bucket across the capture.
type Throughput struct {
	Width   time.Duration `json:"width"`
	Buckets []int64       `json:"buckets"`
}

// View is everything the overview and the flow list need.
type View struct {
	Info       Info            `json:"info"`
	Summary    analyze.Summary `json:"summary"`
	Rows       []analyze.Row   `json:"rows"`
	Throughput Throughput      `json:"throughput"`
	// Results hold the full assessment of each row, for reports.
	Results []analyze.Result `json:"-"`
}

// Detail is one flow in full.
type Detail struct {
	Flow   *flow.Flow     `json:"flow"`
	Result analyze.Result `json:"result"`
	Row    analyze.Row    `json:"row"`
	Series [2]Series      `json:"series"`
}

// Series are the per-direction points for the flow graphs.
type Series struct {
	Segs   []flow.SegPoint    `json:"segs"`
	Acks   []flow.AckPoint    `json:"acks"`
	Flight []flow.FlightPoint `json:"flight"`
	RTT    []flow.RTTPoint    `json:"rtt"`
}

// Capture is one source of packets and what was learned from it.
type Capture struct {
	mu      sync.Mutex
	info    Info
	eng     *flow.Engine
	results map[int]analyze.Result
	view    *View
	viewVer uint64
	changed func()
}

// New returns an empty capture.
func New(id, name, source string, cfg flow.Config) *Capture {
	return &Capture{
		info:    Info{ID: id, Name: name, Source: source, Skipped: map[string]int{}, Loaded: time.Now().UTC()},
		eng:     flow.New(cfg),
		results: map[int]analyze.Result{},
	}
}

// Add decodes and feeds one packet.
func (c *Capture) Add(p pcap.Packet) {
	c.mu.Lock()
	c.add(p)
	c.mu.Unlock()
	c.notify()
}

func (c *Capture) add(p pcap.Packet) {
	c.info.Version++
	if c.info.Link == "" {
		c.info.Link = p.Link.String()
	}
	d, err := decode.Decode(p.Link, p.Data)
	if err != nil {
		reason := "other"
		switch {
		case errors.Is(err, decode.ErrNotTCP):
			reason = "not-tcp"
		case errors.Is(err, decode.ErrShort):
			reason = "truncated"
		case errors.Is(err, decode.ErrLink):
			reason = "link-type"
		}
		c.info.Skipped[reason]++
		c.eng.Skip(p.Time)
		return
	}
	c.eng.Feed(p.Time, d)
}

func (c *Capture) notify() {
	c.mu.Lock()
	fn := c.changed
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// SetLive marks whether packets are still arriving.
func (c *Capture) SetLive(live bool) {
	c.mu.Lock()
	c.info.Live = live
	c.info.Version++
	c.mu.Unlock()
	c.notify()
}

// SetError records why reading stopped.
func (c *Capture) SetError(err error) {
	c.mu.Lock()
	c.info.Error = err.Error()
	c.info.Version++
	c.mu.Unlock()
	c.notify()
}

// batch is how many packets ReadFrom feeds under one lock.
const batch = 256

// ReadFrom reads a whole capture from r. With a follow reader it keeps
// going until ctx is done. Packets already read stay in the capture when
// it fails part way.
func (c *Capture) ReadFrom(ctx context.Context, r io.Reader) error {
	pr, err := pcap.NewReader(r)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.info.Format = string(pr.Format())
	c.mu.Unlock()
	for {
		c.mu.Lock()
		var rerr error
		for range batch {
			p, err := pr.Next()
			if err != nil {
				rerr = err
				break
			}
			c.add(p)
		}
		c.mu.Unlock()
		c.notify()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
		if err := ctx.Err(); err != nil {
			return nil
		}
	}
}

// Info returns the capture's description.
func (c *Capture) Info() Info {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.infoLocked()
}

func (c *Capture) infoLocked() Info {
	in := c.info
	in.Stats = c.eng.Stats()
	in.Flows = len(c.eng.Flows())
	in.Skipped = make(map[string]int, len(c.info.Skipped))
	for k, v := range c.info.Skipped {
		in.Skipped[k] = v
	}
	return in
}

// assess finishes and assesses every flow whose packets changed since the
// last call. The caller holds the lock.
func (c *Capture) assessLocked() ([]analyze.Row, []analyze.Result) {
	start := c.eng.Stats().First
	flows := c.eng.Flows()
	rows := make([]analyze.Row, len(flows))
	res := make([]analyze.Result, len(flows))
	for i, f := range flows {
		f.Finish()
		r := analyze.Assess(f)
		c.results[f.ID] = r
		rows[i] = analyze.RowOf(f, r, start)
		res[i] = r
	}
	return rows, res
}

// View returns the overview of the capture. It is computed again only
// when packets arrived since the last call.
func (c *Capture) View() View {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.view != nil && c.viewVer == c.info.Version {
		return *c.view
	}
	rows, res := c.assessLocked()
	st := c.eng.Stats()
	b, w, _ := c.eng.Throughput()
	v := &View{
		Info:       c.infoLocked(),
		Summary:    analyze.Summarize(rows, res, st.Last.Sub(st.First)),
		Rows:       rows,
		Throughput: Throughput{Width: w, Buckets: append([]int64{}, b...)},
		Results:    res,
	}
	c.view, c.viewVer = v, c.info.Version
	return *v
}

// Detail returns one flow in full.
func (c *Capture) Detail(id int) (Detail, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f := c.eng.Flow(id)
	if f == nil {
		return Detail{}, false
	}
	f.Finish()
	cl := f.Clone()
	r := analyze.Assess(f)
	d := Detail{Flow: cl, Result: r, Row: analyze.RowOf(f, r, c.eng.Stats().First)}
	for i, dir := range cl.Dirs {
		d.Series[i] = Series{
			Segs: nonNil(dir.Segs.Points()), Acks: nonNil(dir.Acks.Points()),
			Flight: nonNil(dir.Flight.Points()), RTT: nonNil(dir.RTT.Points()),
		}
	}
	if d.Flow.Events == nil {
		d.Flow.Events = []flow.Event{}
	}
	return d, true
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Set is the captures a server knows about.
type Set struct {
	mu    sync.Mutex
	list  []*Capture
	subs  map[chan struct{}]struct{}
	newID int
}

// NewSet returns an empty set.
func NewSet() *Set { return &Set{subs: map[chan struct{}]struct{}{}} }

// Add creates a capture in the set.
func (s *Set) Add(name, source string, cfg flow.Config) *Capture {
	s.mu.Lock()
	s.newID++
	c := New(fmt.Sprint(s.newID), name, source, cfg)
	c.changed = s.broadcast
	s.list = append(s.list, c)
	s.mu.Unlock()
	s.broadcast()
	return c
}

// Get returns the capture with the given id.
func (s *Set) Get(id string) *Capture {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.list {
		if c.info.ID == id {
			return c
		}
	}
	return nil
}

// Infos describes every capture, oldest first.
func (s *Set) Infos() []Info {
	s.mu.Lock()
	list := append([]*Capture(nil), s.list...)
	s.mu.Unlock()
	out := make([]Info, 0, len(list))
	for _, c := range list {
		out = append(out, c.Info())
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Loaded.Before(out[j].Loaded) })
	return out
}

// Subscribe returns a channel that receives a value, coalesced, whenever
// a capture changes, and a function to stop.
func (s *Set) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}
}

func (s *Set) broadcast() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
