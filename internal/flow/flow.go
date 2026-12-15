// Package flow follows TCP connections packet by packet and records how
// each one behaved: the handshake, round-trip samples, retransmissions and
// their kind, reordering, duplicate acknowledgements, closed and full
// windows, bytes in flight and stalls.
//
// All times are as seen at the capture point. A round-trip sample for data
// sent by one side measures the path from the capture point to the other
// side and back, so a capture taken next to a client sees the server's data
// acknowledged almost at once and the client's data acknowledged one full
// path later.
//
// An Engine is not safe for concurrent use.
package flow

import (
	"net/netip"
	"sort"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/decode"
)

// Event kinds.
const (
	EvSYN            = "syn"
	EvSYNRetry       = "syn-retry"
	EvSYNACK         = "synack"
	EvSYNACKRetry    = "synack-retry"
	EvRefused        = "refused"
	EvRetransmit     = "retransmit"
	EvFastRetransmit = "fast-retransmit"
	EvRTO            = "rto"
	EvSpurious       = "spurious-retransmit"
	EvOutOfOrder     = "out-of-order"
	EvLost           = "segment-not-captured"
	EvDupACK         = "dup-ack"
	EvZeroWindow     = "zero-window"
	EvWindowOpen     = "window-open"
	EvWindowFull     = "window-full"
	EvProbe          = "window-probe"
	EvKeepAlive      = "keepalive"
	EvReset          = "reset"
	EvFIN            = "fin"
	EvStall          = "stall"
)

// Connection states.
const (
	StateSynSent     = "syn-sent"
	StateEstablished = "established"
	StateClosing     = "closing"
	StateClosed      = "closed"
	StateReset       = "reset"
	StateRefused     = "refused"
	StateMidstream   = "midstream"
)

// Directions. Client is the side that sent the first SYN, or the sender of
// the first packet seen when the handshake was not captured.
const (
	ToServer = 0
	ToClient = 1
)

// Config tunes an Engine. Zero values pick the defaults.
type Config struct {
	// MaxPoints bounds each per-flow series; older points are thinned.
	MaxPoints int
	// MaxEvents bounds the event list of a flow; counts keep growing.
	MaxEvents int
	// MaxFlows bounds the number of flows kept; later flows are counted
	// and dropped.
	MaxFlows int
}

func (c Config) withDefaults() Config {
	if c.MaxPoints <= 0 {
		c.MaxPoints = 4000
	}
	if c.MaxEvents <= 0 {
		c.MaxEvents = 3000
	}
	if c.MaxFlows <= 0 {
		c.MaxFlows = 20000
	}
	return c
}

// Event is one notable thing that happened on a flow.
type Event struct {
	At   time.Duration `json:"at"` // since the flow's first packet
	Dir  int           `json:"dir"`
	Kind string        `json:"kind"`
	Seq  int64         `json:"seq,omitempty"` // relative to the sender's first sequence number
	Len  int           `json:"len,omitempty"`
	Dur  time.Duration `json:"dur,omitempty"`
}

// SegPoint is one data segment, for the time-sequence graph.
type SegPoint struct {
	At  time.Duration `json:"at"`
	Seq int64         `json:"seq"`
	Len int           `json:"len"`
}

// AckPoint is one acknowledgement and the window it advertised.
type AckPoint struct {
	At  time.Duration `json:"at"`
	Ack int64         `json:"ack"`
	Win int64         `json:"win"`
}

// FlightPoint is the unacknowledged data of a sender after a segment.
type FlightPoint struct {
	At     time.Duration `json:"at"`
	Flight int64         `json:"flight"`
	Window int64         `json:"window"`
}

// RTTPoint is one round-trip sample.
type RTTPoint struct {
	At  time.Duration `json:"at"`
	RTT time.Duration `json:"rtt"`
}

// Handshake records the opening of a connection.
type Handshake struct {
	SYN        time.Duration `json:"syn"`
	SYNACK     time.Duration `json:"synack"`
	ACK        time.Duration `json:"ack"`
	SawSYN     bool          `json:"sawSyn"`
	SawSYNACK  bool          `json:"sawSynack"`
	SawACK     bool          `json:"sawAck"`
	SYNRetries int           `json:"synRetries"`
	// ServerRTT is SYN to SYN/ACK: the capture point to the server and back.
	ServerRTT time.Duration `json:"serverRtt"`
	// ClientRTT is SYN/ACK to the client's ACK.
	ClientRTT time.Duration `json:"clientRtt"`
}

// Dir is what one side sent, and what it said about the other side's data.
type Dir struct {
	Packets     int   `json:"packets"`
	Bytes       int64 `json:"bytes"`  // payload bytes on the wire, repeats included
	Unique      int64 `json:"unique"` // highest sequence reached
	DataPackets int   `json:"dataPackets"`
	MSS         int   `json:"mss"` // from its SYN; 0 when not seen
	WScale      int   `json:"wscale"`
	SACK        bool  `json:"sack"`
	Timestamps  bool  `json:"timestamps"`
	// MaxSeg is the largest payload seen from this side.
	MaxSeg int `json:"maxSeg"`
	// Window is the last receive window this side advertised, scaled.
	Window    int64 `json:"window"`
	MaxWindow int64 `json:"maxWindow"`
	MinWindow int64 `json:"minWindow"`
	// MaxFlight is the most data this side had unacknowledged at once.
	// When Estimated is set the capture was taken next to the receiver and
	// flight is reconstructed from acknowledgements one round trip old.
	Estimated bool  `json:"flightEstimated"`
	MaxFlight int64 `json:"maxFlight"`
	// InitialWindow is the data sent before the first acknowledgement of
	// data from the other side.
	InitialWindow int64 `json:"initialWindow"`
	// RampTime is from the first data segment until flight first reached
	// nine tenths of its peak.
	RampTime time.Duration `json:"rampTime"`
	// ZeroWindowTime is how long this side kept its window closed.
	ZeroWindowTime time.Duration  `json:"zeroWindowTime"`
	Counts         map[string]int `json:"counts"`
	FirstData      time.Duration  `json:"firstData"`
	LastData       time.Duration  `json:"lastData"`
	HasData        bool           `json:"hasData"`

	isn     uint32
	haveISN bool
	hi      int64 // highest end of sequence sent, relative
	// ack state about the other direction's data
	ack       int64
	haveAck   bool
	dupAcks   int
	lastDup   time.Duration
	rawWin    uint16
	zeroSince time.Duration
	zeroOpen  bool
	pending   []pend
	lastSend  time.Duration
	lastAdv   time.Duration // when hi last advanced
	hist      []ackRec      // recent acknowledgements this side sent
	peak      int64
	peakAt    time.Duration

	Segs   series[SegPoint]    `json:"-"`
	Acks   series[AckPoint]    `json:"-"`
	Flight series[FlightPoint] `json:"-"`
	RTT    series[RTTPoint]    `json:"-"`
}

type pend struct {
	end    int64
	at     time.Duration
	retran bool
}

// Flow is one TCP connection.
type Flow struct {
	ID        int       `json:"id"`
	Client    string    `json:"client"`
	Server    string    `json:"server"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	State     string    `json:"state"`
	Handshake Handshake `json:"handshake"`
	// Midstream is true when the capture started after the handshake, so
	// window scaling and the client side are guessed.
	Midstream bool          `json:"midstream"`
	Dirs      [2]*Dir       `json:"dirs"`
	Events    []Event       `json:"events"`
	Dropped   int           `json:"droppedEvents"`
	Stalls    int           `json:"stalls"`
	StallTime time.Duration `json:"stallTime"`

	client, server netip.AddrPort
	scaled         bool
	finSeen        [2]bool
	cfg            Config
}

// Duration returns how long the flow lasted.
func (f *Flow) Duration() time.Duration { return f.Last.Sub(f.First) }

// Key names a flow by its two endpoints in either order.
type Key struct{ A, B netip.AddrPort }

func keyOf(a, b netip.AddrPort) Key {
	if a.Addr().Less(b.Addr()) || (a.Addr() == b.Addr() && a.Port() < b.Port()) {
		return Key{a, b}
	}
	return Key{b, a}
}

// Stats counts what the engine was given.
type Stats struct {
	Packets      int       `json:"packets"`
	TCP          int       `json:"tcp"`
	Skipped      int       `json:"skipped"`
	FlowsDropped int       `json:"flowsDropped"`
	First        time.Time `json:"first"`
	Last         time.Time `json:"last"`
}

// Engine assigns packets to flows.
type Engine struct {
	cfg    Config
	flows  map[Key]*Flow
	all    []*Flow
	stats  Stats
	tput   throughput
	lastAt time.Time
}

// New returns an empty engine.
func New(cfg Config) *Engine {
	return &Engine{cfg: cfg.withDefaults(), flows: map[Key]*Flow{}}
}

// Skip counts a frame that was not a TCP segment.
func (e *Engine) Skip(t time.Time) {
	e.stats.Packets++
	e.stats.Skipped++
	e.seen(t)
}

func (e *Engine) seen(t time.Time) time.Time {
	if t.IsZero() {
		// pcapng simple packet blocks carry no time.
		t = e.lastAt
	}
	if e.stats.First.IsZero() || t.Before(e.stats.First) {
		e.stats.First = t
	}
	if t.After(e.stats.Last) {
		e.stats.Last = t
	}
	e.lastAt = t
	return t
}

// Stats returns the counters.
func (e *Engine) Stats() Stats { return e.stats }

// Flows returns every flow in order of first packet. The slice and the
// flows are owned by the engine.
func (e *Engine) Flows() []*Flow { return e.all }

// Flow returns the flow with the given id.
func (e *Engine) Flow(id int) *Flow {
	if id < 1 || id > len(e.all) {
		return nil
	}
	return e.all[id-1]
}

// Throughput returns payload bytes per bucket across all flows, the
// bucket width and the time of the first bucket.
func (e *Engine) Throughput() (buckets []int64, width time.Duration, start time.Time) {
	return e.tput.buckets, e.tput.width, e.stats.First
}

// Feed adds one decoded segment seen at time t.
func (e *Engine) Feed(t time.Time, p decode.Packet) {
	e.stats.Packets++
	e.stats.TCP++
	t = e.seen(t)
	src := netip.AddrPortFrom(p.Src.Unmap(), p.TCP.SrcPort)
	dst := netip.AddrPortFrom(p.Dst.Unmap(), p.TCP.DstPort)
	k := keyOf(src, dst)
	f := e.flows[k]
	isSYN := p.TCP.Flags.Has(decode.SYN) && !p.TCP.Flags.Has(decode.ACK)
	if f != nil && isSYN && f.reused(src, p.TCP.Seq) {
		delete(e.flows, k)
		f = nil
	}
	if f == nil {
		if len(e.all) >= e.cfg.MaxFlows {
			e.stats.FlowsDropped++
			return
		}
		f = newFlow(len(e.all)+1, t, src, dst, p, e.cfg)
		e.flows[k] = f
		e.all = append(e.all, f)
	}
	if p.PayloadLen > 0 {
		e.tput.add(t.Sub(e.stats.First), int64(p.PayloadLen))
	}
	f.feed(t, src, p)
}

func newFlow(id int, t time.Time, src, dst netip.AddrPort, p decode.Packet, cfg Config) *Flow {
	f := &Flow{ID: id, First: t, Last: t, cfg: cfg}
	f.client, f.server = src, dst
	switch fl := p.TCP.Flags; {
	case fl.Has(decode.SYN) && !fl.Has(decode.ACK):
		f.State = StateSynSent
	case fl.Has(decode.SYN | decode.ACK):
		// The SYN was missed; the SYN/ACK sender is the server.
		f.client, f.server = dst, src
		f.State = StateSynSent
	default:
		f.State = StateMidstream
		f.Midstream = true
		// Guess: the side on the lower, well-known port is the server.
		if src.Port() < dst.Port() && src.Port() < 49152 {
			f.client, f.server = dst, src
		}
	}
	f.Client, f.Server = f.client.String(), f.server.String()
	for i := range f.Dirs {
		f.Dirs[i] = &Dir{
			WScale: -1, Counts: map[string]int{}, MinWindow: -1,
			Segs: newSeries[SegPoint](cfg.MaxPoints), Acks: newSeries[AckPoint](cfg.MaxPoints),
			Flight: newSeries[FlightPoint](cfg.MaxPoints), RTT: newSeries[RTTPoint](cfg.MaxPoints),
		}
	}
	return f
}

// reused reports whether a new SYN starts a fresh connection on the same
// four-tuple rather than retrying this one.
func (f *Flow) reused(src netip.AddrPort, seq uint32) bool {
	switch f.State {
	case StateClosed, StateReset, StateRefused:
		d := f.Dirs[f.dirOf(src)]
		return !d.haveISN || d.isn != seq
	}
	return false
}

func (f *Flow) dirOf(src netip.AddrPort) int {
	if src == f.client {
		return ToServer
	}
	return ToClient
}

func (f *Flow) event(ev Event) {
	f.Dirs[ev.Dir].Counts[ev.Kind]++
	if len(f.Events) >= f.cfg.MaxEvents {
		f.Dropped++
		return
	}
	f.Events = append(f.Events, ev)
}

// rel turns an absolute sequence number into an offset from d's initial
// sequence number, choosing the wrap that lands nearest d's highest point.
func (d *Dir) rel(seq uint32) int64 {
	base := d.isn + uint32(d.hi)         //nolint:gosec // modular arithmetic on purpose
	return d.hi + int64(int32(seq-base)) //nolint:gosec // signed distance on purpose
}

// relAck is like rel for acknowledgement numbers of the other direction.
func (d *Dir) relAck(o *Dir, ack uint32) int64 {
	if !o.haveISN {
		o.isn, o.haveISN = ack, true
		return 0
	}
	return o.rel(ack)
}

func (f *Flow) srtt() time.Duration {
	hs := f.Handshake
	if hs.ServerRTT > 0 || hs.ClientRTT > 0 {
		return hs.ServerRTT + hs.ClientRTT
	}
	var best time.Duration
	for _, d := range f.Dirs {
		if n := len(d.RTT.pts); n > 0 {
			best = max(best, d.RTT.pts[n-1].RTT)
		}
	}
	return best
}

func (f *Flow) feed(t time.Time, src netip.AddrPort, p decode.Packet) {
	at := t.Sub(f.First)
	if at < 0 {
		at = 0
	}
	if t.After(f.Last) {
		f.Last = t
	}
	di := f.dirOf(src)
	d, o := f.Dirs[di], f.Dirs[1-di]
	tcp := p.TCP
	fl := tcp.Flags
	d.Packets++
	f.stallCheck(at)

	if fl.Has(decode.SYN) {
		f.syn(at, di, d, p)
	}
	if !d.haveISN {
		d.isn, d.haveISN = tcp.Seq, true
	}
	if fl.Has(decode.RST) {
		if f.State == StateSynSent && di == ToClient {
			f.State = StateRefused
			f.event(Event{At: at, Dir: di, Kind: EvRefused})
		} else {
			f.State = StateReset
			f.event(Event{At: at, Dir: di, Kind: EvReset})
		}
		d.lastSend = at
		return
	}
	if fl.Has(decode.ACK) {
		f.ack(at, di, d, o, p)
	}
	if fl.Has(decode.ACK) && !fl.Has(decode.SYN) && f.State == StateSynSent && di == ToServer && f.Handshake.SawSYNACK && !f.Handshake.SawACK {
		f.Handshake.SawACK = true
		f.Handshake.ACK = at
		f.Handshake.ClientRTT = at - f.Handshake.SYNACK
		f.State = StateEstablished
	}
	if f.State == StateSynSent && !fl.Has(decode.SYN) && p.PayloadLen > 0 {
		f.State = StateEstablished
	}
	f.data(at, di, d, o, p)
	if fl.Has(decode.FIN) && !f.finSeen[di] {
		f.finSeen[di] = true
		f.event(Event{At: at, Dir: di, Kind: EvFIN})
		if f.finSeen[0] && f.finSeen[1] {
			f.State = StateClosed
		} else if f.State != StateReset {
			f.State = StateClosing
		}
	}
	d.lastSend = at
}

func (f *Flow) syn(at time.Duration, di int, d *Dir, p decode.Packet) {
	o := p.TCP.Opt
	hs := &f.Handshake
	ack := p.TCP.Flags.Has(decode.ACK)
	if di == ToServer && !ack {
		if hs.SawSYN {
			hs.SYNRetries++
			f.event(Event{At: at, Dir: di, Kind: EvSYNRetry})
		} else {
			f.event(Event{At: at, Dir: di, Kind: EvSYN})
		}
		hs.SawSYN = true
		hs.SYN = at
	}
	if di == ToClient && ack {
		if hs.SawSYNACK {
			f.event(Event{At: at, Dir: di, Kind: EvSYNACKRetry})
		} else {
			f.event(Event{At: at, Dir: di, Kind: EvSYNACK})
			hs.SawSYNACK = true
			hs.SYNACK = at
			if hs.SawSYN {
				hs.ServerRTT = at - hs.SYN
			}
		}
	}
	d.isn, d.haveISN = p.TCP.Seq+1, true // data starts after the SYN
	d.hi = 0
	d.MSS = int(o.MSS)
	d.WScale = int(o.WScale)
	d.SACK = o.SACKPermitted
	d.Timestamps = o.HasTS
	other := f.Dirs[1-di]
	f.scaled = d.WScale >= 0 && other.WScale >= 0
}

// scale returns the shift applied to windows sent by d. Windows in SYN
// segments are never scaled.
func (f *Flow) scale(d *Dir, syn bool) uint {
	if syn || !f.scaled || d.WScale < 0 {
		return 0
	}
	return uint(d.WScale) //nolint:gosec // 0..14
}

// ack handles what d says about o's data: acknowledgement, window, RTT.
func (f *Flow) ack(at time.Duration, di int, d, o *Dir, p decode.Packet) {
	tcp := p.TCP
	syn := tcp.Flags.Has(decode.SYN)
	ackRel := d.relAck(o, tcp.Ack)
	win := int64(tcp.Window) << f.scale(d, syn)
	pure := p.PayloadLen == 0 && !syn && !tcp.Flags.Has(decode.FIN)

	if d.haveAck && pure && ackRel == d.ack && tcp.Window == d.rawWin && o.hi > d.ack && win > 0 {
		d.dupAcks++
		d.lastDup = at
		f.event(Event{At: at, Dir: di, Kind: EvDupACK, Seq: ackRel})
	}
	if !d.haveAck || ackRel > d.ack {
		d.dupAcks = 0
		d.ack = ackRel
		d.haveAck = true
		f.rttSample(at, o, ackRel)
	}
	// Window bookkeeping.
	if win == 0 && !syn {
		if !d.zeroOpen {
			d.zeroOpen, d.zeroSince = true, at
			f.event(Event{At: at, Dir: di, Kind: EvZeroWindow, Seq: ackRel})
		}
	} else if d.zeroOpen && win > 0 {
		d.zeroOpen = false
		dur := at - d.zeroSince
		d.ZeroWindowTime += dur
		f.event(Event{At: at, Dir: di, Kind: EvWindowOpen, Seq: ackRel, Dur: dur})
	}
	d.rawWin = tcp.Window
	d.Window = win
	if !syn {
		d.MaxWindow = max(d.MaxWindow, win)
		if d.MinWindow < 0 || win < d.MinWindow {
			d.MinWindow = win
		}
	}
	d.Acks.add(AckPoint{At: at, Ack: ackRel, Win: ackRel + win})
	if !syn {
		d.hist = append(d.hist, ackRec{at: at, ack: ackRel, win: win})
		// Keep only what a lagged lookup can still ask for.
		keep := f.srtt() + time.Second
		n := 0
		for n+1 < len(d.hist) && d.hist[n+1].at < at-keep {
			n++
		}
		if n > 0 && n*2 >= len(d.hist) {
			d.hist = append(d.hist[:0], d.hist[n:]...)
		}
	}
}

func (f *Flow) rttSample(at time.Duration, o *Dir, ackRel int64) {
	n := 0
	var last *pend
	for n < len(o.pending) && o.pending[n].end <= ackRel {
		last = &o.pending[n]
		n++
	}
	if last != nil && !last.retran {
		o.RTT.add(RTTPoint{At: at, RTT: at - last.at})
	}
	o.pending = o.pending[n:]
}

// data handles the payload and sequence space of a segment sent by d.
func (f *Flow) data(at time.Duration, di int, d, o *Dir, p decode.Packet) {
	tcp := p.TCP
	n := p.PayloadLen
	syn := tcp.Flags.Has(decode.SYN)
	if syn {
		return
	}
	seq := d.rel(tcp.Seq)
	if n == 0 {
		return
	}
	d.Bytes += int64(n)
	d.DataPackets++
	d.MaxSeg = max(d.MaxSeg, n)
	if !d.HasData {
		d.HasData = true
		d.FirstData = at
	}
	d.LastData = at
	end := seq + int64(n)
	kind := ""
	switch {
	case o.Window == 0 && o.haveAck && seq == o.ack && n == 1:
		kind = EvProbe
	case n <= 1 && seq == d.hi-1:
		kind = EvKeepAlive
	case seq > d.hi && d.hi > 0:
		f.event(Event{At: at, Dir: di, Kind: EvLost, Seq: d.hi, Len: int(seq - d.hi)})
	case end <= d.hi || seq < d.hi:
		kind = f.classifyRepeat(at, d, o, seq, end)
	}
	if kind != "" {
		f.event(Event{At: at, Dir: di, Kind: kind, Seq: seq, Len: n})
		if kind == EvKeepAlive || kind == EvProbe {
			return
		}
		for i := range d.pending {
			if d.pending[i].end > seq && d.pending[i].end-int64(d.MaxSeg) < end {
				d.pending[i].retran = true
			}
		}
	}
	d.Segs.add(SegPoint{At: at, Seq: seq, Len: n})
	if end > d.hi {
		if kind == "" {
			d.pending = append(d.pending, pend{end: end, at: at, retran: false})
		}
		d.hi = end
		d.lastAdv = at
		d.Unique = d.hi
	}
	// Flight and the receive window that bounds it, as the sender knew
	// them. Near the receiver that is what the receiver said one sender
	// round trip ago.
	ack, win, ok := o.ack, o.Window, o.haveAck
	if lag := f.lag(di); lag > 0 {
		d.Estimated = true
		ack, win, ok = o.ackAt(at - lag)
	}
	if !ok {
		return
	}
	if ack <= 0 {
		d.InitialWindow = d.hi
	}
	flight := d.hi - ack
	d.Flight.add(FlightPoint{At: at, Flight: flight, Window: win})
	if flight > d.MaxFlight {
		d.MaxFlight = flight
	}
	if flight > d.peak {
		d.peak, d.peakAt = flight, at
	}
	if win > 0 && flight >= win && kind == "" {
		f.event(Event{At: at, Dir: di, Kind: EvWindowFull, Seq: seq, Len: int(flight)})
	}
}

// lag is how far behind the capture point the sender of direction di is,
// when the capture was taken next to the receiver: the sender sees each
// acknowledgement that much later. It is zero when the capture is near
// the sender or its position is unknown.
func (f *Flow) lag(di int) time.Duration {
	hs := f.Handshake
	if !hs.SawSYNACK || !hs.SawACK {
		return 0
	}
	if di == ToClient && hs.ServerRTT > 2*hs.ClientRTT {
		return hs.ServerRTT
	}
	if di == ToServer && hs.ClientRTT > 2*hs.ServerRTT {
		return hs.ClientRTT
	}
	return 0
}

type ackRec struct {
	at  time.Duration
	ack int64
	win int64
}

// ackAt returns the last acknowledgement and window this side sent at or
// before t.
func (d *Dir) ackAt(t time.Duration) (ack, win int64, ok bool) {
	h := d.hist
	i := sort.Search(len(h), func(i int) bool { return h[i].at > t })
	if i == 0 {
		if len(h) > 0 {
			// Nothing acknowledged yet as far as the sender knows.
			return 0, h[0].win, true
		}
		return 0, 0, false
	}
	return h[i-1].ack, h[i-1].win, true
}

// classifyRepeat names a segment that does not advance the sequence space.
func (f *Flow) classifyRepeat(at time.Duration, d, o *Dir, seq, end int64) string {
	rtt := f.srtt()
	reorder := 3 * time.Millisecond
	if rtt > 0 && rtt < reorder {
		reorder = rtt
	}
	switch {
	case o.haveAck && end <= o.ack:
		return EvSpurious
	// The dup ACKs travel to the sender and the repeat travels back, so
	// near the receiver the repeat comes up to a round trip later.
	case o.dupAcks >= 2 && at-o.lastDup <= 20*time.Millisecond+rtt+rtt/4 && seq == o.ack:
		return EvFastRetransmit
	case at-d.lastAdv < reorder:
		return EvOutOfOrder
	case at-d.lastSend >= max(200*time.Millisecond, rtt):
		return EvRTO
	}
	return EvRetransmit
}

// stallCheck looks at the silence before this packet: if the sender had
// data outstanding throughout, the connection stalled.
func (f *Flow) stallCheck(at time.Duration) {
	var last time.Duration
	for _, d := range f.Dirs {
		last = max(last, d.lastSend)
	}
	gap := at - last
	rtt := f.srtt()
	limit := max(500*time.Millisecond, 4*rtt)
	if gap < limit || last == 0 {
		return
	}
	for si, d := range f.Dirs {
		o := f.Dirs[1-si]
		if !o.haveAck || d.hi <= o.ack {
			continue
		}
		f.Stalls++
		f.StallTime += gap
		f.event(Event{At: last, Dir: si, Kind: EvStall, Dur: gap})
		return
	}
}

// Finish closes open intervals at the end of the capture and computes the
// figures that need the whole flow.
func (f *Flow) Finish() {
	end := f.Last.Sub(f.First)
	for _, d := range f.Dirs {
		if d.zeroOpen {
			d.ZeroWindowTime += end - d.zeroSince
			d.zeroSince = end
		}
		if d.MinWindow < 0 {
			d.MinWindow = 0
		}
		d.RampTime = 0
		if d.peak > 0 {
			target := d.peak * 9 / 10
			for _, fp := range d.Flight.pts {
				if fp.Flight >= target {
					d.RampTime = fp.At - d.FirstData
					break
				}
			}
		}
	}
}

// Clone returns a copy of the flow that later packets will not change,
// with the series points copied out.
func (f *Flow) Clone() *Flow {
	c := *f
	c.Events = append([]Event(nil), f.Events...)
	for i, d := range f.Dirs {
		dc := *d
		dc.Counts = make(map[string]int, len(d.Counts))
		for k, v := range d.Counts {
			dc.Counts[k] = v
		}
		dc.Segs.pts = append([]SegPoint(nil), d.Segs.pts...)
		dc.Acks.pts = append([]AckPoint(nil), d.Acks.pts...)
		dc.Flight.pts = append([]FlightPoint(nil), d.Flight.pts...)
		dc.RTT.pts = append([]RTTPoint(nil), d.RTT.pts...)
		dc.pending = nil
		dc.hist = nil
		c.Dirs[i] = &dc
	}
	return &c
}
