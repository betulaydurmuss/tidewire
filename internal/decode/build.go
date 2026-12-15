package decode

import (
	"encoding/binary"
	"net/netip"
)

// Segment describes a TCP segment to build, for tests and the demo capture.
type Segment struct {
	Src, Dst   netip.AddrPort
	Seq, Ack   uint32
	Flags      Flags
	Window     uint16
	Opt        Options
	PayloadLen int
	// Snap, when positive, keeps only that many bytes of TCP payload in the
	// frame while the IP header still claims PayloadLen.
	Snap int
}

// Build returns an Ethernet frame carrying s over IPv4 or IPv6, with valid
// checksums and a zero-filled payload.
func Build(s Segment) []byte {
	opts := encodeOptions(s.Opt)
	tcpLen := 20 + len(opts)
	keep := s.PayloadLen
	if s.Snap > 0 && s.Snap < keep {
		keep = s.Snap
	}
	v6 := s.Src.Addr().Is6() && !s.Src.Addr().Is4In6()
	ipLen := 20
	etherType := uint16(0x0800)
	if v6 {
		ipLen, etherType = 40, 0x86dd
	}
	frame := make([]byte, 14+ipLen+tcpLen+keep)
	// Locally administered MACs.
	copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 0x02})
	copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x01})
	binary.BigEndian.PutUint16(frame[12:], etherType)
	ip := frame[14:]
	tcp := ip[ipLen:]
	binary.BigEndian.PutUint16(tcp[0:], s.Src.Port())
	binary.BigEndian.PutUint16(tcp[2:], s.Dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], s.Seq)
	binary.BigEndian.PutUint32(tcp[8:], s.Ack)
	tcp[12] = byte(tcpLen/4) << 4
	tcp[13] = byte(s.Flags)
	binary.BigEndian.PutUint16(tcp[14:], s.Window)
	copy(tcp[20:], opts)
	segLen := tcpLen + s.PayloadLen
	src, dst := s.Src.Addr().AsSlice(), s.Dst.Addr().AsSlice()
	if v6 {
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(segLen)) //nolint:gosec // test-sized segments
		ip[6] = 6
		ip[7] = 64
		copy(ip[8:24], src)
		copy(ip[24:40], dst)
	} else {
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+segLen)) //nolint:gosec // test-sized segments
		binary.BigEndian.PutUint16(ip[6:], 0x4000)            // don't fragment
		ip[8] = 64
		ip[9] = 6
		copy(ip[12:16], src)
		copy(ip[16:20], dst)
		binary.BigEndian.PutUint16(ip[10:], checksum(0, ip[:20]))
	}
	// The checksum covers the whole payload, which is zeros, so the bytes
	// left out by Snap do not change it.
	sum := pseudo(src, dst, segLen)
	binary.BigEndian.PutUint16(tcp[16:], checksum(sum, tcp[:tcpLen]))
	return frame
}

func encodeOptions(o Options) []byte {
	var b []byte
	if o.MSS > 0 {
		b = append(b, 2, 4, byte(o.MSS>>8), byte(o.MSS))
	}
	if o.SACKPermitted {
		b = append(b, 4, 2)
	}
	if o.HasTS {
		b = append(b, 8, 10)
		b = binary.BigEndian.AppendUint32(b, o.TSval)
		b = binary.BigEndian.AppendUint32(b, o.TSecr)
	}
	if o.WScale >= 0 {
		b = append(b, 1, 3, 3, byte(o.WScale))
	}
	if len(o.SACK) > 0 {
		b = append(b, 1, 1, 5, byte(2+8*len(o.SACK)))
		for _, blk := range o.SACK {
			b = binary.BigEndian.AppendUint32(b, blk.Left)
			b = binary.BigEndian.AppendUint32(b, blk.Right)
		}
	}
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func pseudo(src, dst []byte, segLen int) uint32 {
	var sum uint32
	for _, a := range [][]byte{src, dst} {
		for i := 0; i+1 < len(a); i += 2 {
			sum += uint32(a[i])<<8 | uint32(a[i+1])
		}
	}
	sum += 6
	sum += uint32(segLen) //nolint:gosec // test-sized segments
	return sum
}

// checksum is the Internet checksum of b, starting from a partial sum.
func checksum(sum uint32, b []byte) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) //nolint:gosec // folded to 16 bits above
}
