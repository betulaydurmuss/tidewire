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
