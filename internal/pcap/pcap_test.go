package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

func TestClassicRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 3, 4, 5, 6, 7, 123456789, time.UTC)
	if err := w.Write(t0, []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(t0.Add(time.Millisecond), []byte{4, 5}); err != nil {
		t.Fatal(err)
	}
	r, err := NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if r.Format() != FormatPcap {
		t.Fatalf("format %s", r.Format())
	}
	p, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	if !p.Time.Equal(t0) || !bytes.Equal(p.Data, []byte{1, 2, 3}) || p.Link != LinkEthernet || p.OrigLen != 3 {
		t.Fatalf("first packet %+v", p)
	}
	p, err = r.Next()
	if err != nil || !p.Time.Equal(t0.Add(time.Millisecond)) || len(p.Data) != 2 {
		t.Fatalf("second packet %+v %v", p, err)
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF, got %v", err)
	}
}

func TestClassicMicrosecondBigEndian(t *testing.T) {
	var b bytes.Buffer
	h := make([]byte, 24)
	binary.BigEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.BigEndian.PutUint32(h[20:], uint32(LinkRaw))
	b.Write(h)
	rec := make([]byte, 16)
	binary.BigEndian.PutUint32(rec[0:], 100)
	binary.BigEndian.PutUint32(rec[4:], 250000)
	binary.BigEndian.PutUint32(rec[8:], 2)
	binary.BigEndian.PutUint32(rec[12:], 60)
	b.Write(rec)
	b.Write([]byte{0x45, 0})
	r, err := NewReader(&b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	if p.Time != time.Unix(100, 250e6).UTC() || p.OrigLen != 60 || p.Link != LinkRaw {
		t.Fatalf("packet %+v", p)
	}
}

func TestTruncatedRecord(t *testing.T) {
	var buf bytes.Buffer
	w, _ := NewWriter(&buf, LinkEthernet)
	_ = w.Write(time.Unix(1, 0), make([]byte, 40))
	data := buf.Bytes()[:buf.Len()-10]
	r, err := NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Next(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("want unexpected EOF, got %v", err)
	}
}

func TestNotACapture(t *testing.T) {
	if _, err := NewReader(bytes.NewReader([]byte("hello, this is text and not packets"))); !errors.Is(err, ErrFormat) {
		t.Fatalf("want ErrFormat, got %v", err)
	}
	if _, err := NewReader(bytes.NewReader(nil)); !errors.Is(err, ErrFormat) {
		t.Fatalf("empty: want ErrFormat, got %v", err)
	}
}

func TestOversizeRecord(t *testing.T) {
	var buf bytes.Buffer
	_, _ = NewWriter(&buf, LinkEthernet)
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[8:], maxPacket+1)
	buf.Write(rec)
	r, _ := NewReader(&buf)
	if _, err := r.Next(); err == nil {
		t.Fatal("want an error for an oversize record")
	}
}

// ngBuilder writes pcapng blocks for tests.
type ngBuilder struct {
	b     bytes.Buffer
	order binary.ByteOrder
}

func (g *ngBuilder) block(typ uint32, body []byte) {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	total := uint32(12 + len(body))
	var h [8]byte
	g.order.PutUint32(h[0:], typ)
	g.order.PutUint32(h[4:], total)
	g.b.Write(h[:])
	g.b.Write(body)
	var tl [4]byte
	g.order.PutUint32(tl[:], total)
	g.b.Write(tl[:])
}

func (g *ngBuilder) shb() {
	body := make([]byte, 16)
	g.order.PutUint32(body[0:], 0x1a2b3c4d)
	g.order.PutUint16(body[4:], 1)
	for i := 8; i < 16; i++ {
		body[i] = 0xff
	}
	g.block(blockSHB, body)
}

func (g *ngBuilder) idb(link LinkType, tsresol int) {
	body := make([]byte, 8)
	g.order.PutUint16(body[0:], uint16(link))
	g.order.PutUint32(body[4:], 65535)
	if tsresol >= 0 {
		opt := make([]byte, 8)
		g.order.PutUint16(opt[0:], 9)
		g.order.PutUint16(opt[2:], 1)
		opt[4] = byte(tsresol)
		body = append(body, opt...)
		body = append(body, 0, 0, 0, 0) // opt_endofopt
	}
	g.block(blockIDB, body)
}

func (g *ngBuilder) epb(ifc uint32, ts uint64, data []byte) {
	body := make([]byte, 20)
	g.order.PutUint32(body[0:], ifc)
	g.order.PutUint32(body[4:], uint32(ts>>32))
	g.order.PutUint32(body[8:], uint32(ts))
	g.order.PutUint32(body[12:], uint32(len(data)))
	g.order.PutUint32(body[16:], uint32(len(data)))
	g.block(blockEPB, append(body, data...))
}

func TestPcapNG(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		g := &ngBuilder{order: order}
		g.shb()
		g.idb(LinkEthernet, -1) // microseconds
		g.idb(LinkRaw, 9)       // nanoseconds
		g.block(0x0bad, []byte{1, 2, 3, 4})
		g.epb(0, 1_500_000, []byte{9, 9, 9})
		g.epb(1, 2_000_000_007, []byte{7})
		r, err := NewReader(&g.b)
		if err != nil {
			t.Fatal(err)
		}
		if r.Format() != FormatPcapNG {
			t.Fatal("format")
		}
		p, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if p.Link != LinkEthernet || p.Time != time.Unix(1, 500e6).UTC() || len(p.Data) != 3 {
			t.Fatalf("%v first %+v", order, p)
		}
		p, err = r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if p.Link != LinkRaw || p.Time != time.Unix(2, 7).UTC() {
			t.Fatalf("%v second %+v", order, p)
		}
		if _, err := r.Next(); !errors.Is(err, io.EOF) {
			t.Fatalf("want EOF, got %v", err)
		}
	}
}

func TestPcapNGUnknownInterface(t *testing.T) {
	g := &ngBuilder{order: binary.LittleEndian}
	g.shb()
	g.epb(0, 1, []byte{1})
	r, err := NewReader(&g.b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Next(); err == nil {
		t.Fatal("want an error for an undescribed interface")
	}
}

func TestResolution(t *testing.T) {
	cases := map[byte]uint64{6: 1e6, 9: 1e9, 0: 1, 0x80 | 10: 1024, 13: 0, 0x80 | 64: 0}
	for in, want := range cases {
		if got := resolution(in); got != want {
			t.Errorf("resolution(%#x) = %d, want %d", in, got, want)
		}
	}
	// Picoseconds go through the wide path.
	in := iface{perSec: 1e12}
	if got := in.time(1_000_000_000_500_000); got != time.Unix(1000, 500).UTC() {
		t.Fatalf("picoseconds: %v", got)
	}
}
