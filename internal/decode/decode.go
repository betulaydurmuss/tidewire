// Package decode turns captured frames into the TCP facts tidewire needs:
// addresses, ports, sequence and acknowledgement numbers, flags, window,
// options and the payload length the IP header claims. Anything that is
// not TCP over IPv4 or IPv6 is reported as ErrNotTCP and skipped.
package decode

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/betulaydurmuss/tidewire/internal/pcap"
)

// Errors that callers count rather than fail on.
var (
	// ErrNotTCP marks a frame that carries something other than TCP, or a
	// non-first IP fragment.
	ErrNotTCP = errors.New("not a TCP segment")
	// ErrShort marks a frame cut off before the end of the TCP header.
	ErrShort = errors.New("frame too short")
	// ErrLink marks a link type this package does not decode.
	ErrLink = errors.New("unsupported link type")
)

// Flags are the TCP control bits.
type Flags uint8

// TCP flags.
const (
	FIN Flags = 1 << iota
	SYN
	RST
	PSH
	ACK
	URG
	ECE
	CWR
)

// Has reports whether every bit of f2 is set.
func (f Flags) Has(f2 Flags) bool { return f&f2 == f2 }

func (f Flags) String() string {
	names := []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}
	var parts []string
	for i, n := range names {
		if f&(1<<i) != 0 {
			parts = append(parts, n)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}

// Block is one SACK block, [Left, Right).
type Block struct{ Left, Right uint32 }

// Options are the TCP options tidewire reads.
type Options struct {
	MSS uint16 // 0 when absent
	// WScale is the window scale shift, or -1 when the option is absent.
	WScale        int8
	SACKPermitted bool
	SACK          []Block
	HasTS         bool
	TSval, TSecr  uint32
}

// TCP is a decoded TCP header.
type TCP struct {
	SrcPort, DstPort uint16
	Seq, Ack         uint32
	Flags            Flags
	Window           uint16
	Opt              Options
}

// Packet is a decoded TCP segment.
type Packet struct {
	Src, Dst netip.Addr
	TTL      uint8
	TCP      TCP
	// PayloadLen is the TCP payload size the IP header implies, which is
	// right even when the capture kept only the first bytes of the frame.
	PayloadLen int
}

// Decode reads one frame of the given link type.
func Decode(link pcap.LinkType, b []byte) (Packet, error) {
	var ip []byte
	switch link {
	case pcap.LinkEthernet:
		if len(b) < 14 {
			return Packet{}, ErrShort
		}
		et := binary.BigEndian.Uint16(b[12:14])
		b = b[14:]
		// 802.1Q, 802.1ad and the old QinQ tag type may be stacked.
		for et == 0x8100 || et == 0x88a8 || et == 0x9100 {
			if len(b) < 4 {
				return Packet{}, ErrShort
			}
			et = binary.BigEndian.Uint16(b[2:4])
			b = b[4:]
		}
		if et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotTCP
		}
		ip = b
	case pcap.LinkNull, pcap.LinkLoop:
		// A 4-byte address family in host (null) or network (loop) order;
		// the IP version nibble says the same thing more reliably.
		if len(b) < 4 {
			return Packet{}, ErrShort
		}
		ip = b[4:]
	case pcap.LinkRaw, pcap.LinkIPv4, pcap.LinkIPv6:
		ip = b
	case pcap.LinkLinuxSLL:
		if len(b) < 16 {
			return Packet{}, ErrShort
		}
		if et := binary.BigEndian.Uint16(b[14:16]); et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotTCP
		}
		ip = b[16:]
	case pcap.LinkSLL2:
		if len(b) < 20 {
			return Packet{}, ErrShort
		}
		if et := binary.BigEndian.Uint16(b[0:2]); et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotTCP
		}
		ip = b[20:]
	default:
		return Packet{}, fmt.Errorf("%w: %s", ErrLink, link)
	}
	return decodeIP(ip)
}

func decodeIP(b []byte) (Packet, error) {
	if len(b) < 1 {
		return Packet{}, ErrShort
	}
	switch b[0] >> 4 {
	case 4:
		return decodeIPv4(b)
	case 6:
		return decodeIPv6(b)
	}
	return Packet{}, ErrNotTCP
}

func decodeIPv4(b []byte) (Packet, error) {
	if len(b) < 20 {
		return Packet{}, ErrShort
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return Packet{}, ErrShort
	}
	if b[9] != 6 {
		return Packet{}, ErrNotTCP
	}
	if frag := binary.BigEndian.Uint16(b[6:8]); frag&0x1fff != 0 {
		return Packet{}, ErrNotTCP
	}
	total := int(binary.BigEndian.Uint16(b[2:4]))
	var p Packet
	p.Src = netip.AddrFrom4([4]byte(b[12:16]))
	p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
	p.TTL = b[8]
	// TSO captures report a total length of zero; fall back to the frame.
	if total == 0 {
		total = len(b)
	}
	if total < ihl {
		return Packet{}, ErrShort
	}
	return p, decodeTCP(&p, b[ihl:], total-ihl)
}

func decodeIPv6(b []byte) (Packet, error) {
	if len(b) < 40 {
		return Packet{}, ErrShort
	}
	var p Packet
	p.Src = netip.AddrFrom16([16]byte(b[8:24]))
	p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
	p.TTL = b[7]
	payload := int(binary.BigEndian.Uint16(b[4:6]))
	next := b[6]
	rest := b[40:]
	if payload == 0 {
		// Jumbograms and TSO captures; use what was captured.
		payload = len(rest)
	}
	for {
		switch next {
		case 6:
			return p, decodeTCP(&p, rest, payload)
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(rest) < 8 {
				return Packet{}, ErrShort
			}
			n := (int(rest[1]) + 1) * 8
			if len(rest) < n || payload < n {
				return Packet{}, ErrShort
			}
			next, rest, payload = rest[0], rest[n:], payload-n
		case 44: // fragment
			if len(rest) < 8 {
				return Packet{}, ErrShort
			}
			if binary.BigEndian.Uint16(rest[2:4])&0xfff8 != 0 {
				return Packet{}, ErrNotTCP
			}
			next, rest, payload = rest[0], rest[8:], payload-8
		default:
			return Packet{}, ErrNotTCP
		}
	}
}

// decodeTCP fills p.TCP from b; segLen is the TCP header plus payload size
// the IP layer reports.
func decodeTCP(p *Packet, b []byte, segLen int) error {
	if len(b) < 20 {
		return ErrShort
	}
	t := &p.TCP
	t.SrcPort = binary.BigEndian.Uint16(b[0:2])
	t.DstPort = binary.BigEndian.Uint16(b[2:4])
	t.Seq = binary.BigEndian.Uint32(b[4:8])
	t.Ack = binary.BigEndian.Uint32(b[8:12])
	off := int(b[12]>>4) * 4
	t.Flags = Flags(b[13])
	t.Window = binary.BigEndian.Uint16(b[14:16])
	t.Opt.WScale = -1
	if off < 20 {
		return fmt.Errorf("%w: data offset %d", ErrShort, off)
	}
	if len(b) < off {
		// Options were cut by the snap length; the fixed header is enough.
		off = min(off, segLen)
		p.PayloadLen = max(segLen-off, 0)
		return nil
	}
	parseOptions(&t.Opt, b[20:off])
	p.PayloadLen = max(segLen-off, 0)
	return nil
}

func parseOptions(o *Options, b []byte) {
	for len(b) > 0 {
		kind := b[0]
		if kind == 0 {
			return
		}
		if kind == 1 {
			b = b[1:]
			continue
		}
		if len(b) < 2 {
			return
		}
		l := int(b[1])
		if l < 2 || l > len(b) {
			return
		}
		v := b[2:l]
		switch {
		case kind == 2 && len(v) == 2:
			o.MSS = binary.BigEndian.Uint16(v)
		case kind == 3 && len(v) == 1:
			o.WScale = int8(min(v[0], 14)) //nolint:gosec // capped at 14 by RFC 7323
		case kind == 4:
			o.SACKPermitted = true
		case kind == 5 && len(v)%8 == 0:
			for i := 0; i+8 <= len(v); i += 8 {
				o.SACK = append(o.SACK, Block{binary.BigEndian.Uint32(v[i:]), binary.BigEndian.Uint32(v[i+4:])})
			}
		case kind == 8 && len(v) == 8:
			o.HasTS = true
			o.TSval = binary.BigEndian.Uint32(v[0:4])
			o.TSecr = binary.BigEndian.Uint32(v[4:8])
		}
		b = b[l:]
	}
}
