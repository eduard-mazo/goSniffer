package capture

import (
	"net/netip"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/ip4defrag"
	"github.com/google/gopacket/layers"
)

type segment struct {
	src, dst           netip.AddrPort
	udp                bool
	seq, ackNum        uint32
	syn, fin, rst, ack bool
	payload            []byte
}

type parseStatus int

const (
	parsedOK       parseStatus = iota
	parsedOther                // no es TCP/UDP sobre IP
	parsedFragment             // fragmento IP retenido a la espera del resto
	parsedBadFrag              // fragmento rechazado por el desfragmentador
)

type packetParser struct {
	seg    segment
	defrag *ip4defrag.IPv4Defragmenter
	// Fragments y Reassembled cuentan fragmentos IPv4 recibidos y datagramas
	// reconstruidos a partir de ellos.
	Fragments, Reassembled uint64
}

func newPacketParser() *packetParser {
	return &packetParser{defrag: ip4defrag.NewIPv4Defragmenter()}
}

// parse extrae el segmento TCP/UDP sobre IPv4/IPv6 (con o sin VLAN, SLL,
// loopback...) reensamblando fragmentos IPv4. El segmento devuelto se
// reutiliza en la siguiente llamada.
func (p *packetParser) parse(data []byte, lt layers.LinkType, ts time.Time) (*segment, parseStatus) {
	pkt := gopacket.NewPacket(data, lt, gopacket.DecodeOptions{Lazy: true, NoCopy: true})

	var src, dst netip.Addr
	var transport gopacket.Packet = pkt
	switch nl := pkt.NetworkLayer().(type) {
	case *layers.IPv4:
		src, _ = netip.AddrFromSlice(nl.SrcIP)
		dst, _ = netip.AddrFromSlice(nl.DstIP)
		if nl.Flags&layers.IPv4MoreFragments != 0 || nl.FragOffset != 0 {
			p.Fragments++
			full, err := p.defrag.DefragIPv4WithTimestamp(nl, ts)
			if err != nil {
				return nil, parsedBadFrag
			}
			if full == nil {
				return nil, parsedFragment
			}
			p.Reassembled++
			var first gopacket.Decoder
			switch full.Protocol {
			case layers.IPProtocolTCP:
				first = layers.LayerTypeTCP
			case layers.IPProtocolUDP:
				first = layers.LayerTypeUDP
			default:
				return nil, parsedOther
			}
			transport = gopacket.NewPacket(full.Payload, first, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		}
	case *layers.IPv6:
		src, _ = netip.AddrFromSlice(nl.SrcIP)
		dst, _ = netip.AddrFromSlice(nl.DstIP)
	default:
		return nil, parsedOther
	}
	src, dst = src.Unmap(), dst.Unmap()

	switch tl := transport.TransportLayer().(type) {
	case *layers.TCP:
		p.seg = segment{
			src:     netip.AddrPortFrom(src, uint16(tl.SrcPort)),
			dst:     netip.AddrPortFrom(dst, uint16(tl.DstPort)),
			seq:     tl.Seq,
			ackNum:  tl.Ack,
			syn:     tl.SYN,
			fin:     tl.FIN,
			rst:     tl.RST,
			ack:     tl.ACK,
			payload: tl.Payload,
		}
	case *layers.UDP:
		p.seg = segment{
			src:     netip.AddrPortFrom(src, uint16(tl.SrcPort)),
			dst:     netip.AddrPortFrom(dst, uint16(tl.DstPort)),
			udp:     true,
			payload: tl.Payload,
		}
	default:
		return nil, parsedOther
	}
	return &p.seg, parsedOK
}

// expire descarta fragmentos incompletos antiguos.
func (p *packetParser) expire(before time.Time) {
	p.defrag.DiscardOlderThan(before)
}
