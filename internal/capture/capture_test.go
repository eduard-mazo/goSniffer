package capture_test

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/iec104"
	"iec104sniffer/internal/modbus"
	"iec104sniffer/internal/testutil/pcapbuild"
)

// run procesa la captura; newProto recibe el mismo escritor que el motor,
// igual que en cmd.
func run(t *testing.T, pcap []byte, cfg capture.Config, newProto func(io.Writer) capture.Protocol) (capture.Stats, string) {
	t.Helper()
	src, err := capture.NewReaderSource(bytes.NewReader(pcap))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cfg.Out = &out
	e := capture.NewEngine(cfg, newProto(&out))
	if err := e.Run(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	e.Finish(src)
	return e.Stats(), out.String()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func contains(t *testing.T, s string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(s, w) {
			t.Errorf("output missing %q\n%s", w, s)
		}
	}
}

func spontFloat(ns, nr uint16, ioa byte) []byte {
	// M_ME_NC_1, COT=3, CA=1, valor 1.0
	return []byte{0x68, 18, byte(ns << 1), byte(ns >> 7), byte(nr << 1), byte(nr >> 7),
		13, 1, 3, 0, 1, 0, ioa, 0, 0, 0x00, 0x00, 0x80, 0x3F, 0x00}
}

func TestIEC104Reassembly(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	c := w.NewConn("10.0.0.1:50000", "10.0.0.2:2404")
	must(t, c.Handshake())
	must(t, c.FromClient([]byte{0x68, 4, 0x07, 0, 0, 0})) // STARTDT act
	must(t, c.FromServer([]byte{0x68, 4, 0x0B, 0, 0, 0})) // STARTDT con
	// Dos APDU en un solo segmento.
	must(t, c.FromServer(append(spontFloat(0, 0, 1), spontFloat(1, 0, 2)...)))
	// Una APDU partida en dos segmentos.
	f := spontFloat(2, 0, 3)
	must(t, c.FromServer(f[:7]))
	must(t, c.FromServer(f[7:]))
	// Retransmisión de la anterior.
	must(t, c.RawFromServer(c.SSeq-uint32(len(f)), f))
	// Hueco: se pierden 20 bytes (APDU N(S)=3), luego llega N(S)=4.
	c.SSeq += 20
	must(t, c.FromServer(spontFloat(4, 0, 5)))
	must(t, c.FromClient([]byte{0x68, 4, 0x01, 0, 10, 0})) // S N(R)=5
	must(t, c.Close())

	st, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{2404}},
		func(w io.Writer) capture.Protocol {
			return iec104.NewDecoder(iec104.Options{Compact: true, K: 12, Out: w})
		})

	contains(t, out,
		"[SYN] connection request",
		"[SYN, ACK] connection accepted",
		"U-frame  STARTDT act",
		"U-frame  STARTDT con",
		"IOA 1 ", "IOA 2 ", "IOA 3 ", "IOA 5 ",
		"[TCP Retransmission]",
		"[TCP gap] 20 bytes missing",
		"N(S) sequence gap: expected 3, got 4",
		"S-frame  N(R)=5",
		"[FIN] connection close",
		"Master → Slave", "Slave → Master",
		"APDUs:                    7 (I: 4, S: 1, U: 2)",
	)
	if strings.Count(out, "IOA 3 ") != 1 {
		t.Errorf("retransmitted APDU decoded twice")
	}
	if st.Frames != 7 || st.Retransmissions != 1 || st.Gaps != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestIEC104MidStreamResync(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	c := w.NewConn("10.0.0.1:50000", "10.0.0.2:2404")
	// Captura iniciada a mitad de una APDU: cola de una trama + trama completa.
	f := spontFloat(7, 0, 9)
	must(t, c.FromServer(append(f[10:], spontFloat(8, 0, 10)...)))
	_, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{2404}},
		func(w io.Writer) capture.Protocol { return iec104.NewDecoder(iec104.Options{Compact: true, Out: w}) })
	contains(t, out, "discarded 10 bytes not matching IEC104 framing", "IOA 10 ")
}

func TestModbusVLANAndIPv6(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	w.VLAN = 100
	c4 := w.NewConn("192.168.1.10:41000", "192.168.1.20:502")
	must(t, c4.FromClient([]byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1}))
	must(t, c4.FromServer([]byte{0, 1, 0, 0, 0, 5, 1, 3, 2, 0x12, 0x34}))
	w.VLAN = 0
	c6 := w.NewConn("[fd00::1]:41001", "[fd00::2]:502")
	// Dos peticiones encadenadas (pipelining) en un mismo segmento.
	must(t, c6.FromClient([]byte{0, 2, 0, 0, 0, 6, 1, 3, 0, 5, 0, 1, 0, 3, 0, 0, 0, 6, 1, 3, 0, 6, 0, 1}))
	must(t, c6.FromServer([]byte{0, 3, 0, 0, 0, 3, 1, 0x83, 0x02}))
	must(t, c6.FromServer([]byte{0, 2, 0, 0, 0, 5, 1, 3, 2, 0, 7}))

	st, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{502}},
		func(w io.Writer) capture.Protocol { return modbus.NewDecoder(modbus.Options{Compact: true, Out: w}) })
	contains(t, out,
		"192.168.1.20:502 → 192.168.1.10:41000",
		"[0]      0x1234",
		"[fd00::1]:41001 → [fd00::2]:502",
		"Exception TID=0x0003",
		"[5]      0x0007",
		"Requests:                 3",
		"Response time:",
	)
	if st.Frames != 6 {
		t.Errorf("frames = %d, want 6", st.Frames)
	}
}

func TestPortAndTargetFiltering(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	a := w.NewConn("10.0.0.1:41000", "10.0.0.2:502")
	b := w.NewConn("10.0.0.3:41000", "10.0.0.4:502")
	other := w.NewConn("10.0.0.1:41000", "10.0.0.2:8080")
	must(t, a.FromClient([]byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1}))
	must(t, b.FromClient([]byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1}))
	must(t, other.FromClient([]byte("GET / HTTP/1.1\r\n")))

	st, out := run(t, buf.Bytes(), capture.Config{
		Ports:   []uint16{502},
		Targets: []netip.Addr{netip.MustParseAddr("10.0.0.4")},
		LocalIP: netip.MustParseAddr("10.0.0.3"),
	}, func(w io.Writer) capture.Protocol { return modbus.NewDecoder(modbus.Options{Compact: true, Out: w}) })
	if st.Filtered != 2 || st.Frames != 1 {
		t.Errorf("stats = %+v", st)
	}
	contains(t, out, "10.0.0.3:41000 → 10.0.0.4:502  TX · Master → Slave")
	if strings.Contains(out, "10.0.0.1") {
		t.Errorf("non-target traffic shown:\n%s", out)
	}
}

func TestBuildBPF(t *testing.T) {
	vlan, plain := capture.BuildBPF(false, []uint16{2405, 2404}, []netip.Addr{netip.MustParseAddr("10.0.0.5")}, "not port 22")
	want := "((tcp and (port 2404 or port 2405)) or (tcp and ip[6:2] & 0x1fff != 0)) and (host 10.0.0.5) and (not port 22)"
	if plain != want {
		t.Errorf("plain = %q", plain)
	}
	if vlan != "("+want+") or (vlan and "+want+")" {
		t.Errorf("vlan = %q", vlan)
	}
}

func TestModbusUDP(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	must(t, w.UDP("10.0.0.1:40000", "10.0.0.2:502", []byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1}))
	must(t, w.UDP("10.0.0.2:502", "10.0.0.1:40000", []byte{0, 1, 0, 0, 0, 5, 1, 3, 2, 0xAB, 0xCD}))
	must(t, w.UDP("10.0.0.2:502", "10.0.0.1:40000", []byte{0, 9, 0, 0, 0, 5, 1})) // truncado
	st, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{502}, UDP: true},
		func(w io.Writer) capture.Protocol { return modbus.NewDecoder(modbus.Options{Compact: true, Out: w}) })
	contains(t, out, "[0]      0xABCD", "RTT 1.000 ms", "datagram ends with 7 bytes of incomplete frame",
		"UDP datagrams analysed:   3")
	if st.Frames != 2 {
		t.Errorf("frames = %d", st.Frames)
	}
	// En modo TCP los datagramas UDP se ignoran.
	st, _ = run(t, buf.Bytes(), capture.Config{Ports: []uint16{502}},
		func(w io.Writer) capture.Protocol { return modbus.NewDecoder(modbus.Options{Out: w}) })
	if st.Frames != 0 || st.Filtered != 3 {
		t.Errorf("UDP decoded in TCP mode: %+v", st)
	}
}

func TestModbusRTUOverTCP(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	c := w.NewConn("10.0.0.1:40000", "10.0.0.9:4001")
	must(t, c.FromClient([]byte{0x01, 0x03, 0x00, 0x00, 0x00, 0x0A, 0xC5, 0xCD}))
	resp := []byte{0x01, 0x03, 0x02, 0x00, 0x2A}
	crc := modbus.CRC16(resp)
	resp = append(resp, byte(crc), byte(crc>>8))
	must(t, c.FromServer(resp[:3])) // respuesta partida en dos segmentos
	must(t, c.FromServer(resp[3:]))
	_, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{4001}},
		func(w io.Writer) capture.Protocol {
			return modbus.NewDecoder(modbus.Options{RTU: true, Compact: true, Out: w})
		})
	contains(t, out, "Request   Unit=1 | FC03 Read Holding Registers | addr=0 qty=10",
		"byte count 2 does not match requested quantity 10", "[0]      0x002A", "Modbus RTU over TCP summary")
}

func TestIPv4FragmentsReassembled(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	c := w.NewConn("10.0.0.1:50000", "10.0.0.2:2404")
	var big []byte
	for i := range 4 {
		big = append(big, spontFloat(uint16(i), 0, byte(10+i))...) // 4 × 20 bytes
	}
	must(t, c.FragmentedFromServer(big, 40, false))                 // 100 bytes TCP → 40+40+20
	must(t, c.FragmentedFromServer(spontFloat(4, 0, 20), 16, true)) // 40 bytes → 16+16+8, en orden inverso
	st, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{2404}},
		func(w io.Writer) capture.Protocol { return iec104.NewDecoder(iec104.Options{Compact: true, Out: w}) })
	contains(t, out, "IOA 10 ", "IOA 13 ", "IOA 20 ", "IPv4 fragments:")
	if st.Frames != 5 || st.Reassembled != 2 {
		t.Errorf("stats = %+v", st)
	}
}

func TestTCPReorderingRecovered(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	c := w.NewConn("10.0.0.1:50000", "10.0.0.2:2404")
	f0, f1, f2 := spontFloat(0, 0, 1), spontFloat(1, 0, 2), spontFloat(2, 0, 3)
	base := c.SSeq
	must(t, c.RawFromServer(base, f0))
	must(t, c.RawFromServer(base+40, f2)) // adelantado
	must(t, c.RawFromServer(base+20, f1)) // llega tarde
	_, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{2404}},
		func(w io.Writer) capture.Protocol { return iec104.NewDecoder(iec104.Options{Compact: true, Out: w}) })
	contains(t, out, "[TCP Out-Of-Order]", "TCP out-of-order fixed:   1")
	if strings.Contains(out, "[TCP gap]") || strings.Contains(out, "[TCP Retransmission]") {
		t.Errorf("reordering reported as loss:\n%s", out)
	}
	i1, i2, i3 := strings.Index(out, "IOA 1 "), strings.Index(out, "IOA 2 "), strings.Index(out, "IOA 3 ")
	if i1 < 0 || i1 > i2 || i2 > i3 {
		t.Errorf("frames not delivered in order:\n%s", out)
	}
}

func TestHeldSegmentReleasedAsGapAtEnd(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	c := w.NewConn("10.0.0.1:50000", "10.0.0.2:2404")
	must(t, c.RawFromServer(c.SSeq, spontFloat(0, 0, 1)))
	must(t, c.RawFromServer(c.SSeq+40, spontFloat(2, 0, 3))) // el intermedio nunca llega
	_, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{2404}},
		func(w io.Writer) capture.Protocol { return iec104.NewDecoder(iec104.Options{Compact: true, Out: w}) })
	contains(t, out, "[TCP gap] 20 bytes missing", "IOA 3 ", "N(S) sequence gap: expected 1, got 2")
}

// Si el receptor confirma bytes posteriores al hueco, la pérdida es de la
// captura: se declara en ese momento y las tramas conservan su marca de tiempo.
func TestAckedHoleReleasedImmediately(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	c := w.NewConn("10.0.0.1:50000", "10.0.0.2:2404")
	must(t, c.FromServer(spontFloat(0, 0, 1)))
	c.SSeq += 20 // N(S)=1 no capturado
	must(t, c.FromServer(spontFloat(2, 0, 3)))
	must(t, c.FromClient([]byte{0x68, 4, 0x01, 0, 6, 0})) // S N(R)=3, ACK más allá del hueco
	_, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{2404}},
		func(w io.Writer) capture.Protocol { return iec104.NewDecoder(iec104.Options{Compact: true, Out: w}) })
	gap, ioa3, sframe := strings.Index(out, "[TCP gap] 20 bytes"), strings.Index(out, "IOA 3 "), strings.Index(out, "S-frame")
	if gap < 0 || ioa3 < 0 || sframe < 0 || !(gap < ioa3 && ioa3 < sframe) {
		t.Fatalf("held frame not released before the S-frame:\n%s", out)
	}
	if !strings.Contains(out, "03:04:05.002 #2 ") {
		t.Errorf("released frame lost its original timestamp/number:\n%s", out)
	}
}
