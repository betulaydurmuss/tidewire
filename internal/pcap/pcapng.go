package pcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"time"
)

// pcapng block types this reader understands. Others are skipped.
const (
	blockSHB = 0x0a0d0d0a
	blockIDB = 0x00000001
	blockPB  = 0x00000002 // obsolete packet block
	blockSPB = 0x00000003
	blockEPB = 0x00000006
)

const maxBlock = maxPacket + 4096

type iface struct {
	link    LinkType
	snapLen uint32
	// units per second of the timestamps, from if_tsresol; 1e6 by default.
	perSec uint64
	offset int64
}

type ng struct {
	r      io.Reader
	order  binary.ByteOrder
	ifaces []iface
	body   []byte
}

func newNG(r io.Reader) (*ng, error) {
	n := &ng{r: r}
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, fmt.Errorf("%w: short section header", ErrFormat)
	}
	if err := n.section(h); err != nil {
		return nil, err
	}
	return n, nil
}

func (n *ng) Format() Format { return FormatPcapNG }

// section reads a section header block whose first 8 bytes are in h. The
// byte order is decided by its byte-order magic, so the length in h is
// read only after that.
func (n *ng) section(h [8]byte) error {
	var bom [4]byte
	if _, err := io.ReadFull(n.r, bom[:]); err != nil {
		return fmt.Errorf("%w: short section header", ErrFormat)
	}
	switch {
	case binary.LittleEndian.Uint32(bom[:]) == 0x1a2b3c4d:
		n.order = binary.LittleEndian
	case binary.BigEndian.Uint32(bom[:]) == 0x1a2b3c4d:
		n.order = binary.BigEndian
	default:
		return fmt.Errorf("%w: bad pcapng byte-order magic", ErrFormat)
	}
	total := n.order.Uint32(h[4:8])
	if total < 28 || total%4 != 0 || total > maxBlock {
		return fmt.Errorf("%w: section header of %d bytes", ErrFormat, total)
	}
	// Version, section length and options are not needed; skip them and
	// the trailing length.
	if _, err := io.CopyN(io.Discard, n.r, int64(total)-12); err != nil {
		return fmt.Errorf("truncated section header: %w", io.ErrUnexpectedEOF)
	}
	n.ifaces = n.ifaces[:0]
	return nil
}

func (n *ng) Next() (Packet, error) {
	for {
		var h [8]byte
		if _, err := io.ReadFull(n.r, h[:]); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return Packet{}, fmt.Errorf("truncated block header: %w", err)
			}
			return Packet{}, err
		}
		if binary.LittleEndian.Uint32(h[:4]) == blockSHB {
			if err := n.section(h); err != nil {
				return Packet{}, err
			}
			continue
		}
		typ := n.order.Uint32(h[0:4])
		total := n.order.Uint32(h[4:8])
		if total < 12 || total%4 != 0 || total > maxBlock {
			return Packet{}, fmt.Errorf("pcapng block of %d bytes", total)
		}
		size := int(total) - 12
		if cap(n.body) < size+4 {
			n.body = make([]byte, size+4)
		}
		n.body = n.body[:size+4]
		if _, err := io.ReadFull(n.r, n.body); err != nil {
			return Packet{}, fmt.Errorf("truncated block: %w", io.ErrUnexpectedEOF)
		}
		body := n.body[:size]
		switch typ {
		case blockIDB:
			if err := n.interfaceBlock(body); err != nil {
				return Packet{}, err
			}
		case blockEPB:
			return n.enhanced(body)
		case blockSPB:
			return n.simple(body)
		case blockPB:
			return n.obsolete(body)
		}
	}
}

func (n *ng) interfaceBlock(b []byte) error {
	if len(b) < 8 {
		return errors.New("short interface description block")
	}
	in := iface{
		link:    LinkType(n.order.Uint16(b[0:2])),
		snapLen: n.order.Uint32(b[4:8]),
		perSec:  1e6,
	}
	for opts := b[8:]; len(opts) >= 4; {
		code := n.order.Uint16(opts[0:2])
		l := int(n.order.Uint16(opts[2:4]))
		if code == 0 || 4+l > len(opts) {
			break
		}
		v := opts[4 : 4+l]
		switch {
		case code == 9 && l == 1:
			in.perSec = resolution(v[0])
		case code == 14 && l == 8:
			in.offset = int64(n.order.Uint64(v)) //nolint:gosec // a signed offset stored unsigned
		}
		opts = opts[4+(l+3)&^3:]
	}
	if in.perSec == 0 {
		return errors.New("interface timestamp resolution is out of range")
	}
	n.ifaces = append(n.ifaces, in)
	return nil
}

// resolution decodes if_tsresol: a power of ten, or of two when the top bit
// is set. Resolutions finer than a nanosecond's thousandth are refused.
func resolution(v byte) uint64 {
	exp := uint64(v & 0x7f)
	if v&0x80 != 0 {
		if exp > 63 {
			return 0
		}
		return 1 << exp
	}
	if exp > 12 {
		return 0
	}
	p := uint64(1)
	for range exp {
		p *= 10
	}
	return p
}

func (n *ng) iface(id uint32) (iface, error) {
	if int(id) >= len(n.ifaces) {
		return iface{}, fmt.Errorf("packet names interface %d, but %d are described", id, len(n.ifaces))
	}
	return n.ifaces[id], nil
}

func (in iface) time(ts uint64) time.Time {
	sec := ts / in.perSec
	rem := ts % in.perSec
	var nsec uint64
	if in.perSec <= 1e9 {
		nsec = rem * (1e9 / in.perSec)
	} else {
		// rem*1e9 may overflow 64 bits for fine resolutions.
		q := new(big.Int).Mul(new(big.Int).SetUint64(rem), big.NewInt(1e9))
		nsec = q.Div(q, new(big.Int).SetUint64(in.perSec)).Uint64()
	}
	if sec > math.MaxInt64/2 {
		sec = 0
	}
	return time.Unix(int64(sec)+in.offset, int64(nsec)).UTC() //nolint:gosec // bounded above
}

func (n *ng) enhanced(b []byte) (Packet, error) {
	if len(b) < 20 {
		return Packet{}, errors.New("short enhanced packet block")
	}
	in, err := n.iface(n.order.Uint32(b[0:4]))
	if err != nil {
		return Packet{}, err
	}
	ts := uint64(n.order.Uint32(b[4:8]))<<32 | uint64(n.order.Uint32(b[8:12]))
	capLen := n.order.Uint32(b[12:16])
	orig := n.order.Uint32(b[16:20])
	if int(capLen) > len(b)-20 {
		return Packet{}, fmt.Errorf("enhanced packet claims %d bytes, block holds %d", capLen, len(b)-20)
	}
	return Packet{Time: in.time(ts), Data: b[20 : 20+capLen], OrigLen: int(orig), Link: in.link}, nil
}

func (n *ng) simple(b []byte) (Packet, error) {
	if len(b) < 4 {
		return Packet{}, errors.New("short simple packet block")
	}
	in, err := n.iface(0)
	if err != nil {
		return Packet{}, err
	}
	orig := n.order.Uint32(b[0:4])
	capLen := min(int(orig), len(b)-4)
	if in.snapLen > 0 {
		capLen = min(capLen, int(in.snapLen))
	}
	// A simple packet block has no timestamp.
	return Packet{Data: b[4 : 4+capLen], OrigLen: int(orig), Link: in.link}, nil
}

func (n *ng) obsolete(b []byte) (Packet, error) {
	if len(b) < 20 {
		return Packet{}, errors.New("short packet block")
	}
	in, err := n.iface(uint32(n.order.Uint16(b[0:2])))
	if err != nil {
		return Packet{}, err
	}
	ts := uint64(n.order.Uint32(b[4:8]))<<32 | uint64(n.order.Uint32(b[8:12]))
	capLen := n.order.Uint32(b[12:16])
	orig := n.order.Uint32(b[16:20])
	if int(capLen) > len(b)-20 {
		return Packet{}, errors.New("packet block is shorter than its captured length")
	}
	return Packet{Time: in.time(ts), Data: b[20 : 20+capLen], OrigLen: int(orig), Link: in.link}, nil
}
