package demo

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"time"

	"github.com/betulaydurmuss/tidewire/internal/pcap"
)

// Start is the wall-clock time the demo capture begins.
var Start = time.Date(2026, 11, 3, 9, 30, 0, 0, time.UTC)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func scenarios() []conn {
	const client = "192.0.2.10"
	cs := []conn{
		// A healthy download over a fast path.
		{client: ap(client + ":50110"), server: ap("198.51.100.20:443"), start: 200 * time.Millisecond,
			rtt: 24 * time.Millisecond, bandwidth: 6e6, size: 6 << 20, request: 380, wscale: true, sack: true, think: 3 * time.Millisecond},
		// A lossy wireless hop: fast retransmits and a timeout or two.
		{client: ap(client + ":50111"), server: ap("198.51.100.31:443"), start: 1500 * time.Millisecond,
			rtt: 60 * time.Millisecond, bandwidth: 2.5e6, loss: 0.02, dropSegs: map[int]bool{40: true, 41: true, 42: true, 43: true}, size: 3 << 20, request: 410, wscale: true, sack: true, think: 8 * time.Millisecond},
		// A slow reader: the client application stops reading and the
		// window closes.
		{client: ap(client + ":50112"), server: ap("203.0.113.40:8443"), start: 3 * time.Second,
			rtt: 30 * time.Millisecond, bandwidth: 5e6, size: 4 << 20, request: 300, wscale: true, sack: true,
			rbuf: 256 << 10, readRate: 1.2e6, readPause: [2]time.Duration{5 * time.Second, 2500 * time.Millisecond}, think: 2 * time.Millisecond},
		// A long path without window scaling: 64 KiB per round trip.
		{client: ap(client + ":50113"), server: ap("203.0.113.77:80"), start: 900 * time.Millisecond,
			rtt: 160 * time.Millisecond, bandwidth: 12e6, size: 2 << 20, request: 220, wscale: false, sack: true, rbuf: 65535, think: 5 * time.Millisecond},
		// Nothing listens on this port.
		{client: ap(client + ":50114"), server: ap("198.51.100.20:8080"), start: 4200 * time.Millisecond, rtt: 24 * time.Millisecond, refuse: true},
		// Two SYNs lost before the server answers.
		{client: ap(client + ":50115"), server: ap("198.51.100.52:443"), start: 2 * time.Second,
			rtt: 45 * time.Millisecond, bandwidth: 4e6, synLoss: 2, size: 600 << 10, request: 350, wscale: true, sack: true, think: 4 * time.Millisecond},
		// The server resets the connection part way through.
		{client: ap(client + ":50116"), server: ap("203.0.113.12:443"), start: 6 * time.Second,
			rtt: 38 * time.Millisecond, bandwidth: 3e6, size: 2 << 20, resetAfter: 700 << 10, request: 390, wscale: true, sack: true, think: 6 * time.Millisecond},
		// An upload from the client over a link that drops a few segments.
		{client: ap(client + ":50117"), server: ap("198.51.100.90:443"), start: 7 * time.Second,
			rtt: 52 * time.Millisecond, bandwidth: 1.5e6, loss: 0.01, size: 1500 << 10, upload: true, wscale: true, sack: true},
		// The same over IPv6, healthy.
		{client: ap("[2001:db8:10::a]:50118"), server: ap("[2001:db8:20::14]:443"), start: 5 * time.Second,
			rtt: 28 * time.Millisecond, bandwidth: 4e6, size: 1500 << 10, request: 400, wscale: true, sack: true, think: 2 * time.Millisecond},
	}
	// Short API calls spread across the capture.
	for i := range 14 {
		srv := fmt.Sprintf("198.51.100.%d:443", 120+i%4)
		cs = append(cs, conn{
			client: ap(fmt.Sprintf("%s:%d", client, 50200+i)), server: ap(srv),
			start: time.Duration(300+i*650) * time.Millisecond,
			rtt:   time.Duration(18+i%5*7) * time.Millisecond, bandwidth: 3e6,
			size: int64(2000 + i*1700), request: 250 + i*20, wscale: true, sack: true,
			think: time.Duration(10+i%3*25) * time.Millisecond,
		})
	}
	for i := range cs {
		cs[i].seed = uint64(i + 1) //nolint:gosec // small index
	}
	return cs
}

// Frames simulates every scenario and returns the frames in time order.
func Frames() []Frame {
	var all []Frame
	for _, c := range scenarios() {
		all = append(all, run(c)...)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].At < all[j].At })
	return all
}

// WritePcap writes the demo capture as a classic pcap file.
func WritePcap(w io.Writer) (int, error) {
	pw, err := pcap.NewWriter(w, pcap.LinkEthernet)
	if err != nil {
		return 0, err
	}
	frames := Frames()
	for _, f := range frames {
		if err := pw.Write(Start.Add(f.At), f.Data); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay hands the demo frames to fn in step with a clock running speed
// times faster than real time, returning after the last frame or when ctx
// is done. It is the live source for the panel's demo mode.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: len(f.Data), Link: pcap.LinkEthernet})
	}
}
