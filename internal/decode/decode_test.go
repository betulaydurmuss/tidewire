package decode

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/betulaydurmuss/tidewire/internal/pcap"
)

var (
	client = netip.MustParseAddrPort("192.0.2.10:51000")
	server = netip.MustParseAddrPort("198.51.100.20:443")
)

func TestRoundTripIPv4(t *testing.T) {
	seg := Segment{
		Src: client, Dst: server, Seq: 1000, Ack: 0, Flags: SYN, Window: 64240,
		Opt: Options{MSS: 1460, WScale: 7, SACKPermitted: true, HasTS: true, TSval: 11, TSecr: 0},
	}
	p, err := Decode(pcap.LinkEthernet, Build(seg))
	if err != nil {
		t.Fatal(err)
	}
	if p.Src != client.Addr() || p.Dst != server.Addr() || p.TCP.SrcPort != 51000 || p.TCP.DstPort != 443 {
		t.Fatalf("addresses %+v", p)
	}
	o := p.TCP.Opt
	if p.TCP.Flags != SYN || p.TCP.Seq != 1000 || p.TCP.Window != 64240 || o.MSS != 1460 || o.WScale != 7 || !o.SACKPermitted || !o.HasTS || o.TSval != 11 {
		t.Fatalf("header %+v", p.TCP)
	}
	if p.PayloadLen != 0 || p.TTL != 64 {
		t.Fatalf("payload %d ttl %d", p.PayloadLen, p.TTL)
	}
}

func TestRoundTripIPv6WithSACK(t *testing.T) {
	c := netip.MustParseAddrPort("[2001:db8::10]:40000")
	s := netip.MustParseAddrPort("[2001:db8:1::20]:80")
	seg := Segment{Src: c, Dst: s, Seq: 5, Ack: 9, Flags: ACK, Window: 500, PayloadLen: 1200,
		Opt: Options{WScale: -1, SACK: []Block{{100, 200}, {300, 400}}}}
	p, err := Decode(pcap.LinkEthernet, Build(seg))
	if err != nil {
		t.Fatal(err)
	}
	if p.Src != c.Addr() || p.PayloadLen != 1200 || p.TCP.Opt.WScale != -1 {
		t.Fatalf("%+v", p)
	}
	if len(p.TCP.Opt.SACK) != 2 || p.TCP.Opt.SACK[1] != (Block{300, 400}) {
		t.Fatalf("sack %+v", p.TCP.Opt.SACK)
	}
}

func TestSnapLengthKeepsClaimedPayload(t *testing.T) {
	seg := Segment{Src: client, Dst: server, Flags: ACK | PSH, PayloadLen: 1448, Snap: 10, Opt: Options{WScale: -1}}
	frame := Build(seg)
	if len(frame) != 14+20+20+10 {
		t.Fatalf("frame length %d", len(frame))
	}
	p, err := Decode(pcap.LinkEthernet, frame)
	if err != nil {
		t.Fatal(err)
	}
	if p.PayloadLen != 1448 {
		t.Fatalf("payload %d", p.PayloadLen)
	}
	// Cut inside the options: the fixed header still decodes.
	seg = Segment{Src: client, Dst: server, Flags: SYN, Opt: Options{MSS: 1460, HasTS: true, WScale: 2}}
	frame = Build(seg)
	p, err = Decode(pcap.LinkEthernet, frame[:14+20+22])
	if err != nil || p.TCP.Flags != SYN || p.TCP.Opt.MSS != 0 {
		t.Fatalf("cut options: %+v %v", p, err)
	}
}

func TestChecksumsValid(t *testing.T) {
	frame := Build(Segment{Src: client, Dst: server, Flags: ACK, PayloadLen: 7, Opt: Options{WScale: -1}})
	ip := frame[14:34]
	if checksum(0, ip) != 0 {
		t.Fatal("IPv4 header checksum does not verify")
	}
	tcp := frame[34:]
	if checksum(pseudo(client.Addr().AsSlice(), server.Addr().AsSlice(), len(tcp)), tcp) != 0 {
		t.Fatal("TCP checksum does not verify")
	}
}

func TestVLANAndOtherLinks(t *testing.T) {
	eth := Build(Segment{Src: client, Dst: server, Flags: ACK, Opt: Options{WScale: -1}})
	ipPart := eth[14:]

	// Two stacked VLAN tags.
	tagged := append([]byte{}, eth[:12]...)
	tagged = append(tagged, 0x88, 0xa8, 0, 10, 0x81, 0x00, 0, 20, 0x08, 0x00)
	tagged = append(tagged, ipPart...)

	null := append([]byte{2, 0, 0, 0}, ipPart...)
	sll := make([]byte, 16)
	binary.BigEndian.PutUint16(sll[14:], 0x0800)
	sll = append(sll, ipPart...)
	sll2 := make([]byte, 20)
	binary.BigEndian.PutUint16(sll2[0:], 0x0800)
	sll2 = append(sll2, ipPart...)

	cases := []struct {
		link pcap.LinkType
		b    []byte
	}{
		{pcap.LinkEthernet, tagged},
		{pcap.LinkNull, null},
		{pcap.LinkLoop, null},
		{pcap.LinkRaw, ipPart},
		{pcap.LinkIPv4, ipPart},
		{pcap.LinkLinuxSLL, sll},
		{pcap.LinkSLL2, sll2},
	}
	for _, c := range cases {
		p, err := Decode(c.link, c.b)
		if err != nil || p.Dst != server.Addr() {
			t.Errorf("%s: %+v %v", c.link, p, err)
		}
	}
}

func TestNotTCP(t *testing.T) {
	eth := Build(Segment{Src: client, Dst: server, Flags: ACK, Opt: Options{WScale: -1}})
	arp := append([]byte{}, eth...)
	binary.BigEndian.PutUint16(arp[12:], 0x0806)
	udp := append([]byte{}, eth...)
	udp[14+9] = 17
	frag := append([]byte{}, eth...)
	binary.BigEndian.PutUint16(frag[14+6:], 0x0010)
	for name, b := range map[string][]byte{"arp": arp, "udp": udp, "fragment": frag} {
		if _, err := Decode(pcap.LinkEthernet, b); !errors.Is(err, ErrNotTCP) {
			t.Errorf("%s: want ErrNotTCP, got %v", name, err)
		}
	}
	if _, err := Decode(pcap.LinkType(147), eth); !errors.Is(err, ErrLink) {
		t.Errorf("want ErrLink, got %v", err)
	}
	if _, err := Decode(pcap.LinkEthernet, eth[:30]); !errors.Is(err, ErrShort) {
		t.Errorf("want ErrShort, got %v", err)
	}
}

func TestIPv6ExtensionHeaders(t *testing.T) {
	c := netip.MustParseAddrPort("[2001:db8::1]:1000")
	s := netip.MustParseAddrPort("[2001:db8::2]:2000")
	eth := Build(Segment{Src: c, Dst: s, Flags: ACK, PayloadLen: 4, Opt: Options{WScale: -1}})
	ip := eth[14:]
	// Insert a hop-by-hop header (8 bytes) and a first fragment header.
	hbh := []byte{44, 0, 0, 0, 0, 0, 0, 0}
	fr := []byte{6, 0, 0, 0, 0, 0, 0, 1}
	out := append([]byte{}, ip[:40]...)
	out[6] = 0
	binary.BigEndian.PutUint16(out[4:], binary.BigEndian.Uint16(ip[4:6])+16)
	out = append(out, hbh...)
	out = append(out, fr...)
	out = append(out, ip[40:]...)
	p, err := Decode(pcap.LinkRaw, out)
	if err != nil || p.PayloadLen != 4 || p.TCP.DstPort != 2000 {
		t.Fatalf("%+v %v", p, err)
	}
	// A later fragment is skipped.
	binary.BigEndian.PutUint16(out[40+8+2:], 0x0008)
	if _, err := Decode(pcap.LinkRaw, out); !errors.Is(err, ErrNotTCP) {
		t.Fatalf("want ErrNotTCP, got %v", err)
	}
}

func TestFlagsString(t *testing.T) {
	if got := (SYN | ACK).String(); got != "SYN|ACK" {
		t.Fatal(got)
	}
	if got := Flags(0).String(); got != "none" {
		t.Fatal(got)
	}
	if !(SYN | ACK).Has(ACK) || SYN.Has(ACK) {
		t.Fatal("Has")
	}
}

func TestMalformedOptions(t *testing.T) {
	var o Options
	o.WScale = -1
	parseOptions(&o, []byte{2, 4, 5})          // truncated MSS
	parseOptions(&o, []byte{3, 3, 30})         // scale above 14 is capped
	parseOptions(&o, []byte{1, 1, 99, 0, 2})   // zero length stops parsing
	parseOptions(&o, []byte{5, 6, 1, 2, 3, 4}) // SACK not a multiple of 8
	if o.WScale != 14 || o.MSS != 0 || len(o.SACK) != 0 {
		t.Fatalf("%+v", o)
	}
}
