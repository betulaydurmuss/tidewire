// Package pcap reads packet captures in the classic pcap format and in
// pcapng, and writes classic pcap. It knows nothing about the packets
// themselves: it hands back their bytes, their time and the link type.
package pcap

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// LinkType is the data link type of a capture, as registered with tcpdump.org.
type LinkType uint32

// Link types tidewire decodes.
const (
	LinkNull     LinkType = 0
	LinkEthernet LinkType = 1
	LinkRaw      LinkType = 101
	LinkLoop     LinkType = 108
	LinkLinuxSLL LinkType = 113
	LinkIPv4     LinkType = 228
	LinkIPv6     LinkType = 229
	LinkSLL2     LinkType = 276
)

func (l LinkType) String() string {
	switch l {
	case LinkNull:
		return "null"
	case LinkEthernet:
		return "ethernet"
	case LinkRaw:
		return "raw"
	case LinkLoop:
		return "loop"
	case LinkLinuxSLL:
		return "linux-sll"
	case LinkIPv4:
		return "ipv4"
	case LinkIPv6:
		return "ipv6"
	case LinkSLL2:
		return "linux-sll2"
	}
	return fmt.Sprintf("linktype-%d", uint32(l))
}

// Packet is one captured frame.
type Packet struct {
	Time time.Time
	// Data holds the captured bytes, possibly fewer than OrigLen when the
	// capture used a snap length. It is valid until the next Next call.
	Data    []byte
	OrigLen int
	Link    LinkType
}

// Format names a capture file format.
type Format string

// Formats.
const (
	FormatPcap   Format = "pcap"
	FormatPcapNG Format = "pcapng"
)

// maxPacket bounds a single record so a corrupt length cannot make the
// reader allocate without limit.
const maxPacket = 256 * 1024

// ErrFormat reports bytes that are not a capture this package reads.
var ErrFormat = errors.New("not a pcap or pcapng capture")

// Reader yields the packets of a capture in file order.
type Reader interface {
	// Next returns the next packet, or io.EOF after the last one.
	Next() (Packet, error)
	Format() Format
}

// NewReader detects the format from the first four bytes.
func NewReader(r io.Reader) (Reader, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	head, err := br.Peek(4)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: file is shorter than a header", ErrFormat)
		}
		return nil, err
	}
	switch {
	case binary.LittleEndian.Uint32(head) == 0x0a0d0d0a:
		return newNG(br)
	default:
		return newClassic(br)
	}
}

// classic reads the original libpcap format.
type classic struct {
	r     io.Reader
	order binary.ByteOrder
	nano  bool
	link  LinkType
	hdr   [16]byte
	buf   []byte
}

func newClassic(r io.Reader) (*classic, error) {
	var h [24]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, fmt.Errorf("%w: short file header", ErrFormat)
	}
	c := &classic{r: r}
	switch magic := binary.LittleEndian.Uint32(h[:4]); magic {
	case 0xa1b2c3d4:
		c.order = binary.LittleEndian
	case 0xa1b23c4d:
		c.order, c.nano = binary.LittleEndian, true
	case 0xd4c3b2a1:
		c.order = binary.BigEndian
	case 0x4d3cb2a1:
		c.order, c.nano = binary.BigEndian, true
	default:
		return nil, fmt.Errorf("%w: magic %08x", ErrFormat, magic)
	}
	// The low 28 bits carry the link type; the top bits are FCS flags.
	c.link = LinkType(c.order.Uint32(h[20:24]) & 0x0fffffff)
	return c, nil
}

func (c *classic) Format() Format { return FormatPcap }

func (c *classic) Next() (Packet, error) {
	if _, err := io.ReadFull(c.r, c.hdr[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return Packet{}, fmt.Errorf("truncated record header: %w", err)
		}
		return Packet{}, err
	}
	sec := c.order.Uint32(c.hdr[0:4])
	frac := c.order.Uint32(c.hdr[4:8])
	capLen := c.order.Uint32(c.hdr[8:12])
	origLen := c.order.Uint32(c.hdr[12:16])
	if capLen > maxPacket {
		return Packet{}, fmt.Errorf("record of %d bytes is larger than %d", capLen, maxPacket)
	}
	if cap(c.buf) < int(capLen) {
		c.buf = make([]byte, capLen)
	}
	c.buf = c.buf[:capLen]
	if _, err := io.ReadFull(c.r, c.buf); err != nil {
		return Packet{}, fmt.Errorf("truncated record: %w", io.ErrUnexpectedEOF)
	}
	nsec := int64(frac) * 1000
	if c.nano {
		nsec = int64(frac)
	}
	return Packet{
		Time:    time.Unix(int64(sec), nsec).UTC(),
		Data:    c.buf,
		OrigLen: int(origLen),
		Link:    c.link,
	}, nil
}

// Writer writes a classic pcap file with nanosecond timestamps.
type Writer struct {
	w    io.Writer
	link LinkType
	hdr  [16]byte
}

// NewWriter writes the file header.
func NewWriter(w io.Writer, link LinkType) (*Writer, error) {
	var h [24]byte
	binary.LittleEndian.PutUint32(h[0:], 0xa1b23c4d)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], maxPacket)
	binary.LittleEndian.PutUint32(h[20:], uint32(link))
	if _, err := w.Write(h[:]); err != nil {
		return nil, err
	}
	return &Writer{w: w, link: link}, nil
}

// Write appends one packet captured whole.
func (w *Writer) Write(t time.Time, data []byte) error {
	if len(data) > maxPacket {
		return fmt.Errorf("packet of %d bytes is larger than %d", len(data), maxPacket)
	}
	ns := t.UnixNano()
	binary.LittleEndian.PutUint32(w.hdr[0:], uint32(ns/1e9))     //nolint:gosec // capture times fit in 32 bits until 2106
	binary.LittleEndian.PutUint32(w.hdr[4:], uint32(ns%1e9))     //nolint:gosec // always below 1e9
	binary.LittleEndian.PutUint32(w.hdr[8:], uint32(len(data)))  //nolint:gosec // bounded by maxPacket
	binary.LittleEndian.PutUint32(w.hdr[12:], uint32(len(data))) //nolint:gosec // bounded by maxPacket
	if _, err := w.w.Write(w.hdr[:]); err != nil {
		return err
	}
	_, err := w.w.Write(data)
	return err
}
