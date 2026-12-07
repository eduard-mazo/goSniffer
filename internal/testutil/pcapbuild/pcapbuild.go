// Package pcapbuild genera capturas pcap sintéticas (Ethernet/IPv4|IPv6/TCP)
// para pruebas de extremo a extremo.
package pcapbuild

import (
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Writer escribe paquetes con marcas de tiempo crecientes.
type Writer struct {
	w    *pcapgo.Writer
	Time time.Time
	// VLAN, si no es 0, etiqueta los paquetes con 802.1Q.
	VLAN uint16
	// Step es el incremento de tiempo entre paquetes.
	Step time.Duration
	ipID uint16
}

// New crea un escritor pcap Ethernet.
func New(w io.Writer) (*Writer, error) {
	pw := pcapgo.NewWriter(w)
	if err := pw.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		return nil, err
	}
	return &Writer{
		w:    pw,
		Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Step: time.Millisecond,
	}, nil
}

// Flags de TCP.
type Flags struct{ SYN, ACK, FIN, RST, PSH bool }

// Packet escribe un segmento TCP.
func (w *Writer) Packet(src, dst netip.AddrPort, seq, ack uint32, f Flags, payload []byte) error {
	eth := &layers.Ethernet{
		SrcMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		DstMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(src.Port()),
		DstPort: layers.TCPPort(dst.Port()),
		Seq:     seq,
		Ack:     ack,
		SYN:     f.SYN,
		ACK:     f.ACK,
		FIN:     f.FIN,
		RST:     f.RST,
		PSH:     f.PSH,
		Window:  65535,
	}
	var ip gopacket.SerializableLayer
	var ethType layers.EthernetType
	if src.Addr().Is4() {
		ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP,
			SrcIP: src.Addr().AsSlice(), DstIP: dst.Addr().AsSlice()}
		_ = tcp.SetNetworkLayerForChecksum(ip4)
		ip, ethType = ip4, layers.EthernetTypeIPv4
	} else {
		ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP,
			SrcIP: src.Addr().AsSlice(), DstIP: dst.Addr().AsSlice()}
		_ = tcp.SetNetworkLayerForChecksum(ip6)
		ip, ethType = ip6, layers.EthernetTypeIPv6
	}
	ls := []gopacket.SerializableLayer{eth}
	if w.VLAN != 0 {
		eth.EthernetType = layers.EthernetTypeDot1Q
		ls = append(ls, &layers.Dot1Q{VLANIdentifier: w.VLAN, Type: ethType})
	} else {
		eth.EthernetType = ethType
	}
	ls = append(ls, ip, tcp, gopacket.Payload(payload))

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		return err
	}
	data := buf.Bytes()
	w.Time = w.Time.Add(w.Step)
	return w.w.WritePacket(gopacket.CaptureInfo{Timestamp: w.Time, CaptureLength: len(data), Length: len(data)}, data)
}

// Conn simula una conexión TCP con números de secuencia coherentes.
type Conn struct {
	w              *Writer
	Client, Server netip.AddrPort
	CSeq, SSeq     uint32 // próximo número de secuencia de cada extremo
}

// NewConn crea una conexión (sin enviar nada).
func (w *Writer) NewConn(client, server string) *Conn {
	return &Conn{
		w:      w,
		Client: netip.MustParseAddrPort(client),
		Server: netip.MustParseAddrPort(server),
		CSeq:   1000,
		SSeq:   5000,
	}
}

// Handshake envía SYN, SYN-ACK y ACK.
func (c *Conn) Handshake() error {
	if err := c.w.Packet(c.Client, c.Server, c.CSeq, 0, Flags{SYN: true}, nil); err != nil {
		return err
	}
	c.CSeq++
	if err := c.w.Packet(c.Server, c.Client, c.SSeq, c.CSeq, Flags{SYN: true, ACK: true}, nil); err != nil {
		return err
	}
	c.SSeq++
	return c.w.Packet(c.Client, c.Server, c.CSeq, c.SSeq, Flags{ACK: true}, nil)
}

// FromClient envía datos del cliente (master) al servidor.
func (c *Conn) FromClient(p []byte) error {
	err := c.w.Packet(c.Client, c.Server, c.CSeq, c.SSeq, Flags{ACK: true, PSH: true}, p)
	c.CSeq += uint32(len(p))
	return err
}

// FromServer envía datos del servidor (slave) al cliente.
func (c *Conn) FromServer(p []byte) error {
	err := c.w.Packet(c.Server, c.Client, c.SSeq, c.CSeq, Flags{ACK: true, PSH: true}, p)
	c.SSeq += uint32(len(p))
	return err
}

// RawFromServer envía datos del servidor con un número de secuencia arbitrario
// (retransmisiones, huecos) sin avanzar el estado.
func (c *Conn) RawFromServer(seq uint32, p []byte) error {
	return c.w.Packet(c.Server, c.Client, seq, c.CSeq, Flags{ACK: true, PSH: true}, p)
}

// Close envía FIN desde el cliente.
func (c *Conn) Close() error {
	err := c.w.Packet(c.Client, c.Server, c.CSeq, c.SSeq, Flags{FIN: true, ACK: true}, nil)
	c.CSeq++
	return err
}

func (w *Writer) write(ls ...gopacket.SerializableLayer) error {
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		return err
	}
	data := buf.Bytes()
	w.Time = w.Time.Add(w.Step)
	return w.w.WritePacket(gopacket.CaptureInfo{Timestamp: w.Time, CaptureLength: len(data), Length: len(data)}, data)
}

func ethernet() *layers.Ethernet {
	return &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
}

// UDP escribe un datagrama UDP sobre IPv4.
func (w *Writer) UDP(src, dst string, payload []byte) error {
	s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: s.Addr().AsSlice(), DstIP: d.Addr().AsSlice()}
	udp := &layers.UDP{SrcPort: layers.UDPPort(s.Port()), DstPort: layers.UDPPort(d.Port())}
	_ = udp.SetNetworkLayerForChecksum(ip)
	return w.write(ethernet(), ip, udp, gopacket.Payload(payload))
}

// FragmentedFromServer envía datos del servidor como un segmento TCP dividido
// en fragmentos IPv4 de como máximo fragSize bytes (múltiplo de 8). Si
// reverse es true, los fragmentos se escriben en orden inverso.
func (c *Conn) FragmentedFromServer(p []byte, fragSize int, reverse bool) error {
	src, dst := c.Server, c.Client
	tcp := &layers.TCP{SrcPort: layers.TCPPort(src.Port()), DstPort: layers.TCPPort(dst.Port()),
		Seq: c.SSeq, Ack: c.CSeq, ACK: true, PSH: true, Window: 65535}
	pseudo := &layers.IPv4{Version: 4, Protocol: layers.IPProtocolTCP, SrcIP: src.Addr().AsSlice(), DstIP: dst.Addr().AsSlice()}
	_ = tcp.SetNetworkLayerForChecksum(pseudo)
	seg := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(seg, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, tcp, gopacket.Payload(p)); err != nil {
		return err
	}
	body := seg.Bytes()
	c.w.ipID++
	id := c.w.ipID
	var frags [][]gopacket.SerializableLayer
	for off := 0; off < len(body); off += fragSize {
		end := min(off+fragSize, len(body))
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, Id: id,
			SrcIP: src.Addr().AsSlice(), DstIP: dst.Addr().AsSlice(), FragOffset: uint16(off / 8)}
		if end < len(body) {
			ip.Flags = layers.IPv4MoreFragments
		}
		frags = append(frags, []gopacket.SerializableLayer{ethernet(), ip, gopacket.Payload(body[off:end])})
	}
	if reverse {
		for i, j := 0, len(frags)-1; i < j; i, j = i+1, j-1 {
			frags[i], frags[j] = frags[j], frags[i]
		}
	}
	for _, f := range frags {
		if err := c.w.write(f...); err != nil {
			return err
		}
	}
	c.SSeq += uint32(len(p))
	return nil
}
