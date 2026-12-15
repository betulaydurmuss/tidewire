// Package demo makes a capture to explore without a network: a small TCP
// simulator plays a set of connections (a healthy download, a lossy link,
// a slow reader, a path without window scaling, a refused port, lost SYNs,
// a reset, an upload and a batch of short requests) and records what a
// capture next to the client would have seen. Addresses come from the
// documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and
// 2001:db8::/32.
package demo

import (
	"container/heap"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/decode"
)

// Frame is one recorded packet.
type Frame struct {
	At   time.Duration
	Data []byte
}

// conn describes one simulated connection. The capture point is always
// next to the client.
type conn struct {
	client, server netip.AddrPort
	start          time.Duration
	rtt            time.Duration
	bandwidth      float64 // bytes per second from sender to receiver
	loss           float64 // chance a data segment is dropped on the path
	dropSegs       map[int]bool
	size           int64 // bytes the sender sends
	request        int   // bytes the client sends first when downloading
	upload         bool  // the client sends size bytes instead of the server
	wscale         bool
	sack           bool
	rbuf           int64   // receive buffer of the receiver
	readRate       float64 // bytes per second the receiving application reads; 0 is instant
	readPause      [2]time.Duration
	synLoss        int
	refuse         bool
	resetAfter     int64
	mss            int
	think          time.Duration
	seed           uint64
}

type event struct {
	at  time.Duration
	seq int
	fn  func()
}

type queue []*event

func (q queue) Len() int { return len(q) }
func (q queue) Less(i, j int) bool {
	if q[i].at != q[j].at {
		return q[i].at < q[j].at
	}
	return q[i].seq < q[j].seq
}
func (q queue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *queue) Push(x any)   { *q = append(*q, x.(*event)) }
func (q *queue) Pop() any {
	old := *q
	e := old[len(old)-1]
	*q = old[:len(old)-1]
	return e
}

// sim runs one connection.
type sim struct {
	c      conn
	q      queue
	now    time.Duration
	n      int
	frames []Frame
	rng    *rand.Rand
	owd    time.Duration

	cisn, sisn uint32

	// sender
	una, nxt   int64
	cwnd, ssth int64
	dupacks    int
	recovery   bool
	recover    int64
	rto        time.Duration
	rtoGen     int
	persistGen int
	probes     int
	rwnd       int64
	linkFree   time.Duration
	segNo      int
	finSent    bool
	reqAcked   bool
	started    bool
	done       bool

	// receiver
	rcvNxt   int64
	ooo      map[int64]int64 // start -> end
	buffered int64
	unacked  int
	ackGen   int
	lastWin  int64
	finRcvd  bool
}

const maxSteps = 2_000_000

func run(c conn) []Frame {
	if c.mss == 0 {
		c.mss = 1448
	}
	if c.rbuf == 0 {
		c.rbuf = 4 << 20
	}
	// A seeded generator keeps the demo the same on every run.
	rng := rand.New(rand.NewPCG(c.seed, c.seed^0x9e3779b97f4a7c15)) //nolint:gosec // not for secrets
	s := &sim{c: c, rng: rng, owd: c.rtt / 2, ooo: map[int64]int64{}}
	s.cisn = s.rng.Uint32()
	s.sisn = s.rng.Uint32()
	s.cwnd = int64(10 * c.mss)
	s.ssth = 1 << 40
	s.rto = max(200*time.Millisecond, c.rtt*2)
	s.lastWin = c.rbuf
	s.rwnd = s.advertised()
	s.at(c.start, s.clientSYN(0))
	for steps := 0; s.q.Len() > 0 && steps < maxSteps; steps++ {
		e := heap.Pop(&s.q).(*event)
		s.now = e.at
		e.fn()
	}
	return s.frames
}

func (s *sim) at(t time.Duration, fn func()) {
	s.n++
	heap.Push(&s.q, &event{at: t, seq: s.n, fn: fn})
}

// Roles: in a download the server sends and the client receives.
func (s *sim) senderIsClient() bool { return s.c.upload }

func (s *sim) addr(client bool) netip.AddrPort {
	if client {
		return s.c.client
	}
	return s.c.server
}

// record stores a frame if the capture point (the client) sees it: a
// client packet when it leaves, a server packet when it arrives.
func (s *sim) record(at time.Duration, seg decode.Segment) {
	s.frames = append(s.frames, Frame{At: at, Data: decode.Build(seg)})
}

// transmit sends a segment from one side. It is recorded at the capture
// point and delivered to the other side unless lost.
func (s *sim) transmit(fromClient bool, seg decode.Segment, size int, lost bool, deliver func()) {
	seg.Src, seg.Dst = s.addr(fromClient), s.addr(!fromClient)
	dep := s.now
	if size > 0 && fromClient == s.senderIsClient() && s.c.bandwidth > 0 {
		dep = max(s.now, s.linkFree)
		s.linkFree = dep + time.Duration(float64(size)/s.c.bandwidth*float64(time.Second))
		dep = s.linkFree
	}
	arrive := dep + s.owd
	if fromClient {
		s.record(s.now, seg)
		if !lost {
			s.at(arrive, deliver)
		}
		return
	}
	if !lost {
		s.record(arrive, seg)
		s.at(arrive, deliver)
	}
}

func (s *sim) opts(syn bool) decode.Options {
	o := decode.Options{WScale: -1}
	if syn {
		o.MSS = uint16(s.c.mss + 12) //nolint:gosec // small constant
		o.SACKPermitted = s.c.sack
		if s.c.wscale {
			o.WScale = 7
		}
	}
	return o
}

// --- handshake ---

func (s *sim) clientSYN(try int) func() {
	return func() {
		if s.started {
			return
		}
		lost := try < s.c.synLoss
		s.transmit(true, decode.Segment{Seq: s.cisn, Flags: decode.SYN, Window: 64240, Opt: s.opts(true)}, 0, lost, s.serverSYN)
		if try < 5 {
			s.at(s.now+time.Second<<try, s.clientSYN(try+1))
		}
	}
}

func (s *sim) serverSYN() {
	if s.started {
		return
	}
	s.started = true
	if s.c.refuse {
		s.transmit(false, decode.Segment{Seq: 0, Ack: s.cisn + 1, Flags: decode.RST | decode.ACK}, 0, false, func() {})
		return
	}
	s.transmit(false, decode.Segment{Seq: s.sisn, Ack: s.cisn + 1, Flags: decode.SYN | decode.ACK, Window: 65160, Opt: s.opts(true)}, 0, false, s.clientEstablished)
}

func (s *sim) clientEstablished() {
	s.transmit(true, decode.Segment{Seq: s.cisn + 1, Ack: s.sisn + 1, Flags: decode.ACK, Window: s.advertise()}, 0, false, func() {})
	if s.c.upload {
		s.sendData()
		return
	}
	req := s.c.request
	s.transmit(true, decode.Segment{Seq: s.cisn + 1, Ack: s.sisn + 1, Flags: decode.ACK | decode.PSH, Window: s.advertise(), PayloadLen: req}, req, false, func() {
		s.reqAcked = true
		s.at(s.now+s.c.think, s.sendData)
	})
}

// --- sequence helpers ---

// isn of the sender and of the receiver, and the receiver's data length.
func (s *sim) sndISN() uint32 {
	if s.c.upload {
		return s.cisn
	}
	return s.sisn
}

func (s *sim) rcvISN() uint32 {
	if s.c.upload {
		return s.sisn
	}
	return s.cisn
}

func (s *sim) rcvData() uint32 {
	if s.c.upload {
		return 0
	}
	return uint32(s.c.request) //nolint:gosec // a small request size
}

func (s *sim) senderSeg(off int64, n int, fl decode.Flags) decode.Segment {
	return decode.Segment{
		Seq:   s.sndISN() + 1 + uint32(off), //nolint:gosec // modular
		Ack:   s.rcvISN() + 1 + s.rcvData(),
		Flags: fl | decode.ACK, Window: 0xffff, Opt: s.opts(false), PayloadLen: n,
	}
}

// --- sender ---

func (s *sim) sendData() {
	if s.done {
		return
	}
	for s.nxt < s.c.size {
		limit := min(s.cwnd, max(s.rwnd, 0))
		if !s.started || s.rwnd == 0 && s.nxt > s.una {
			break
		}
		if s.rwnd == 0 {
			// Window closed with nothing outstanding: probe later.
			s.armPersist()
			break
		}
		n := int64(s.c.mss)
		if rem := s.c.size - s.nxt; rem < n {
			n = rem
		}
		if s.nxt-s.una+n > limit {
			break
		}
		s.sendSeg(s.nxt, int(n))
		s.nxt += n
		if s.c.resetAfter > 0 && s.nxt >= s.c.resetAfter {
			s.done = true
			s.transmit(s.senderIsClient(), decode.Segment{Seq: s.senderSeg(s.nxt, 0, 0).Seq, Ack: s.senderSeg(0, 0, 0).Ack, Flags: decode.RST | decode.ACK}, 0, false, func() {})
			return
		}
	}
	if s.nxt >= s.c.size && s.una >= s.c.size && !s.finSent {
		s.finSent = true
		s.transmit(s.senderIsClient(), s.senderSeg(s.c.size, 0, decode.FIN), 0, false, s.receiverFIN)
	}
	s.armRTO()
}

func (s *sim) sendSeg(off int64, n int) {
	s.segNo++
	lost := s.c.dropSegs[s.segNo] || (s.c.loss > 0 && s.rng.Float64() < s.c.loss)
	s.transmit(s.senderIsClient(), s.senderSeg(off, n, decode.PSH), n, lost, func() { s.receive(off, int64(n)) })
}

func (s *sim) armRTO() {
	if s.una >= s.nxt {
		return
	}
	s.rtoGen++
	gen := s.rtoGen
	s.at(s.now+s.rto, func() {
		if gen != s.rtoGen || s.una >= s.nxt || s.done {
			return
		}
		flight := s.nxt - s.una
		s.ssth = max(flight/2, int64(2*s.c.mss))
		s.cwnd = int64(s.c.mss)
		s.recovery = false
		s.dupacks = 0
		s.rto = min(s.rto*2, 8*time.Second)
		s.nxt = s.una // go back to the first unacknowledged byte
		s.sendData()
	})
}

func (s *sim) armPersist() {
	s.persistGen++
	gen := s.persistGen
	wait := max(s.rto, 300*time.Millisecond) << min(s.probes, 4)
	s.at(s.now+wait, func() {
		if gen != s.persistGen || s.rwnd > 0 || s.done || s.nxt >= s.c.size || s.nxt > s.una {
			return
		}
		// One byte of new data probes the closed window. If the receiver
		// has no room it drops the byte and the next acknowledgement
		// rolls nxt back.
		s.probes++
		off := s.nxt
		s.nxt++
		s.transmit(s.senderIsClient(), s.senderSeg(off, 1, 0), 1, false, func() { s.receive(off, 1) })
		s.armPersist()
	})
}

// senderAck handles an acknowledgement from the receiver.
func (s *sim) senderAck(ack, win int64) {
	s.rwnd = win
	if win == 0 {
		// Nothing beyond ack fits; it will be sent again once the window opens.
		s.nxt = max(ack, s.una)
	} else {
		s.probes = 0
	}
	if s.done {
		return
	}
	mss := int64(s.c.mss)
	switch {
	case ack > s.una:
		acked := ack - s.una
		s.una = ack
		s.nxt = max(s.nxt, s.una)
		s.dupacks = 0
		s.rto = max(200*time.Millisecond, s.c.rtt*2)
		switch {
		case s.recovery:
			if ack >= s.recover {
				s.recovery = false
				s.cwnd = s.ssth
			} else {
				// Partial acknowledgement: repair the next hole now.
				s.sendSeg(s.una, int(min(mss, s.c.size-s.una)))
			}
		case s.cwnd < s.ssth:
			s.cwnd += min(acked, 2*mss)
		default:
			s.cwnd += max(mss*mss/s.cwnd, 1)
		}
		s.rtoGen++
	case ack == s.una && s.nxt > s.una:
		s.dupacks++
		if s.dupacks == 3 && !s.recovery {
			s.ssth = max((s.nxt-s.una)/2, 2*mss)
			s.cwnd = s.ssth + 3*mss
			s.recovery, s.recover = true, s.nxt
			s.sendSeg(s.una, int(min(mss, s.c.size-s.una)))
		} else if s.recovery {
			s.cwnd += mss
		}
	}
	s.sendData()
}

// --- receiver ---

func (s *sim) window() int64 { return max(s.c.rbuf-s.buffered, 0) }

func (s *sim) advertise() uint16 {
	w := s.window()
	if w < int64(s.c.mss) {
		// Silly window avoidance: less than a segment of room is no room.
		w = 0
	}
	if s.c.wscale {
		w >>= 7
	}
	return uint16(min(w, 0xffff)) //nolint:gosec // clamped
}

func (s *sim) advertised() int64 {
	if s.c.wscale {
		return int64(s.advertise()) << 7
	}
	return int64(s.advertise())
}

func (s *sim) receive(off, n int64) {
	if s.done {
		return
	}
	end := off + n
	switch {
	case off == s.rcvNxt && s.window() >= n:
		s.rcvNxt = end
		for {
			e, ok := s.ooo[s.rcvNxt]
			if !ok {
				break
			}
			delete(s.ooo, s.rcvNxt)
			s.rcvNxt = e
		}
		s.consume(n)
		s.unacked++
		if s.unacked >= 2 || len(s.ooo) > 0 {
			s.sendAck(nil)
		} else {
			s.delayAck()
		}
	case off > s.rcvNxt && s.window() >= n:
		s.ooo[off] = end
		s.sendAck(s.sackBlocks())
	default:
		s.sendAck(nil)
	}
}

func (s *sim) consume(n int64) {
	if s.c.readRate == 0 {
		return
	}
	was := s.buffered == 0
	s.buffered += n
	if was {
		s.at(s.now+10*time.Millisecond, s.read)
	}
}

// read drains the buffer at readRate and opens the window again.
func (s *sim) read() {
	if s.buffered == 0 || s.done {
		return
	}
	rate := s.c.readRate
	if p := s.c.readPause; p[1] > 0 && s.now >= p[0] && s.now < p[0]+p[1] {
		rate = 0
	}
	before := s.advertised()
	s.buffered = max(s.buffered-int64(rate*0.01), 0)
	after := s.advertised()
	if (before < int64(s.c.mss) && after >= int64(s.c.mss)) || after-before >= s.c.rbuf/4 {
		s.sendAck(nil)
	}
	if s.buffered > 0 {
		s.at(s.now+10*time.Millisecond, s.read)
	}
}

func (s *sim) delayAck() {
	s.ackGen++
	gen := s.ackGen
	s.at(s.now+40*time.Millisecond, func() {
		if gen == s.ackGen && s.unacked > 0 {
			s.sendAck(nil)
		}
	})
}

func (s *sim) sackBlocks() []decode.Block {
	if !s.c.sack {
		return nil
	}
	starts := make([]int64, 0, len(s.ooo))
	for st := range s.ooo {
		starts = append(starts, st)
	}
	slices.Sort(starts)
	var b []decode.Block
	base := s.sndISN() + 1
	for _, st := range starts {
		b = append(b, decode.Block{Left: base + uint32(st), Right: base + uint32(s.ooo[st])}) //nolint:gosec // modular
		if len(b) == 3 {
			break
		}
	}
	return b
}

func (s *sim) sendAck(sack []decode.Block) {
	s.unacked = 0
	s.ackGen++
	ack := s.rcvNxt
	if s.finRcvd {
		ack++
	}
	win := s.advertised()
	s.lastWin = win
	o := decode.Options{WScale: -1, SACK: sack}
	seg := decode.Segment{
		Seq:    s.rcvISN() + 1 + s.rcvData(),
		Ack:    s.sndISN() + 1 + uint32(ack), //nolint:gosec // modular
		Flags:  decode.ACK,
		Window: s.advertise(), Opt: o,
	}
	acked := s.rcvNxt
	s.transmit(!s.senderIsClient(), seg, 0, false, func() { s.senderAck(acked, win) })
}

func (s *sim) receiverFIN() {
	s.finRcvd = true
	seg := decode.Segment{
		Seq:   s.rcvISN() + 1 + s.rcvData(),
		Ack:   s.sndISN() + 1 + uint32(s.rcvNxt) + 1, //nolint:gosec // modular
		Flags: decode.FIN | decode.ACK, Window: s.advertise(), Opt: decode.Options{WScale: -1},
	}
	s.transmit(!s.senderIsClient(), seg, 0, false, func() {
		last := s.senderSeg(s.c.size+1, 0, 0)
		last.Ack++
		s.transmit(s.senderIsClient(), last, 0, false, func() {})
	})
}
