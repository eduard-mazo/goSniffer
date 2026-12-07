// gendemo genera capturas pcap de demostración con los escenarios que un
// sniffer industrial debe resolver (tramas agrupadas o partidas, retransmisiones,
// desorden, fragmentación IP, pipelining Modbus, RTU sobre TCP, UDP...).
//
//	go run ./tools/gendemo -out demo
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"iec104sniffer/internal/modbus"
	"iec104sniffer/internal/testutil/pcapbuild"
)

func main() {
	out := flag.String("out", "demo", "directorio de salida")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err)
	}
	for name, gen := range map[string]func(*pcapbuild.Writer) error{
		"iec104_demo.pcap":       iec104Demo,
		"iec104_transport.pcap":  iec104Transport,
		"iec104_short_asdu.pcap": iec104Short,
		"modbus_demo.pcap":       modbusDemo,
		"modbus_rtu.pcap":        modbusRTU,
		"modbus_udp.pcap":        modbusUDP,
	} {
		path := filepath.Join(*out, name)
		f, err := os.Create(path)
		if err != nil {
			fail(err)
		}
		w, err := pcapbuild.New(f)
		if err != nil {
			fail(err)
		}
		if err := gen(w); err != nil {
			fail(fmt.Errorf("%s: %w", name, err))
		}
		if err := f.Close(); err != nil {
			fail(err)
		}
		fmt.Println("escrito", path)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// errs encadena llamadas que pueden fallar.
type errs struct{ err error }

func (e *errs) do(err error) {
	if e.err == nil {
		e.err = err
	}
}

// ---------------------------------------------------------------------------
// IEC 60870-5-104

func f32le(f float32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, math.Float32bits(f))
	return b
}

func apdu(ns, nr uint16, asdu ...byte) []byte {
	return append([]byte{0x68, byte(4 + len(asdu)), byte(ns << 1), byte(ns >> 7), byte(nr << 1), byte(nr >> 7)}, asdu...)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var cp56 = []byte{0x3B, 0x04, 0x0F, 0x0A, 0x05 | 6<<5, 12, 26} // 2026-12-05 10:15:01.083 sáb

func iec104Demo(w *pcapbuild.Writer) error {
	var e errs
	c := w.NewConn("10.10.0.5:51000", "10.10.0.20:2404")
	e.do(c.Handshake())
	e.do(c.FromClient([]byte{0x68, 4, 0x07, 0, 0, 0})) // STARTDT act
	e.do(c.FromServer([]byte{0x68, 4, 0x0B, 0, 0, 0})) // STARTDT con
	// Interrogación general
	e.do(c.FromClient(apdu(0, 0, 100, 1, 6, 0, 1, 0, 0, 0, 0, 20)))
	e.do(c.FromServer(apdu(0, 1, 100, 1, 7, 0, 1, 0, 0, 0, 0, 20)))
	// Dos APDU en un solo segmento: flotantes + puntos simples en secuencia (SQ=1)
	e.do(c.FromServer(cat(
		apdu(1, 1, cat([]byte{13, 2, 20, 0, 1, 0, 0xE9, 0x03, 0}, f32le(230.5), []byte{0, 0xEA, 0x03, 0}, f32le(-1.25), []byte{0x80})...),
		apdu(2, 1, 1, 0x83, 20, 0, 1, 0, 0xD0, 0x07, 0, 1, 0, 0x81),
	)))
	// Valor normalizado partido en dos segmentos TCP
	norm := apdu(3, 1, 9, 1, 20, 0, 1, 0, 0xA0, 0x0F, 0, 0x00, 0x40, 0x00) // IOA 4000
	e.do(c.FromServer(norm[:8]))
	e.do(c.FromServer(norm[8:]))
	// Retransmisión TCP de la misma APDU
	e.do(c.RawFromServer(c.SSeq-uint32(len(norm)), norm))
	// Contador integrado (fin de interrogación incluido)
	e.do(c.FromServer(apdu(4, 1, 15, 1, 37, 0, 1, 0, 0x10, 0x27, 0, 0xE8, 0x03, 0, 0, 0x01)))
	e.do(c.FromServer(apdu(5, 1, 100, 1, 10, 0, 1, 0, 0, 0, 0, 20)))
	e.do(c.FromClient([]byte{0x68, 4, 0x01, 0, 12, 0})) // S N(R)=6
	// Mando doble con selección; el esclavo lo rechaza (P/N=1), originador 3
	e.do(c.FromClient(apdu(1, 6, 46, 1, 6, 3, 1, 0, 0x88, 0x13, 0, 0x86)))
	e.do(c.FromServer(apdu(6, 2, 46, 1, 0x40|7, 3, 1, 0, 0x88, 0x13, 0, 0x86)))
	// Evento espontáneo con tiempo
	e.do(c.FromServer(apdu(7, 2, cat([]byte{31, 1, 3, 0, 1, 0, 0xB8, 0x0B, 0, 0x02}, cp56)...)))
	// Se pierde la APDU N(S)=8 en la captura
	c.SSeq += 16
	e.do(c.FromServer(apdu(9, 2, cat([]byte{13, 1, 3, 0, 1, 0, 0xE9, 0x03, 0}, f32le(231.0), []byte{0})...)))
	e.do(c.FromClient([]byte{0x68, 4, 0x43, 0, 0, 0})) // TESTFR act
	e.do(c.FromServer([]byte{0x68, 4, 0x83, 0, 0, 0})) // TESTFR con
	e.do(c.Close())
	return e.err
}

// iec104Transport: fragmentación IP y segmentos TCP desordenados.
func iec104Transport(w *pcapbuild.Writer) error {
	var e errs
	c := w.NewConn("10.10.0.5:51000", "10.10.0.20:2404")
	var burst []byte
	for i := range 6 {
		burst = append(burst, apdu(uint16(i), 0, cat([]byte{13, 1, 3, 0, 1, 0, byte(100 + i), 0, 0}, f32le(float32(i)*1.5), []byte{0})...)...)
	}
	e.do(c.FragmentedFromServer(burst, 48, false)) // 120 bytes + TCP en 3 fragmentos IP
	a := apdu(6, 0, cat([]byte{13, 1, 3, 0, 1, 0, 110, 0, 0}, f32le(10), []byte{0})...)
	b := apdu(7, 0, cat([]byte{13, 1, 3, 0, 1, 0, 111, 0, 0}, f32le(11), []byte{0})...)
	base := c.SSeq
	e.do(c.RawFromServer(base+uint32(len(a)), b)) // llega antes...
	e.do(c.RawFromServer(base, a))                // ...que su predecesor
	c.SSeq += uint32(len(a) + len(b))
	return e.err
}

// iec104Short: equipo con COT de 1 octeto, CA de 1 octeto e IOA de 2 octetos.
func iec104Short(w *pcapbuild.Writer) error {
	var e errs
	c := w.NewConn("10.10.0.5:51000", "10.10.0.30:2404")
	e.do(c.FromServer(apdu(0, 0, 11, 2, 3, 7, 0x34, 0x12, 0xE8, 0x03, 0x00, 0x35, 0x12, 0x18, 0xFC, 0x01)))
	return e.err
}

// ---------------------------------------------------------------------------
// Modbus

func mbap(tid uint16, unit byte, pdu ...byte) []byte {
	b := make([]byte, 7, 7+len(pdu))
	binary.BigEndian.PutUint16(b[0:], tid)
	binary.BigEndian.PutUint16(b[4:], uint16(1+len(pdu)))
	b[6] = unit
	return append(b, pdu...)
}

func modbusDemo(w *pcapbuild.Writer) error {
	var e errs
	a := w.NewConn("192.168.1.10:41000", "192.168.1.20:502")
	b := w.NewConn("192.168.1.11:42000", "192.168.1.20:502")
	e.do(a.Handshake())
	// FC03 con dos float32 (CDAB)
	e.do(a.FromClient(mbap(1, 1, 3, 0x00, 0x64, 0x00, 0x04)))
	e.do(a.FromServer(mbap(1, 1, 3, 8, 0x00, 0x00, 0x41, 0x48, 0x00, 0x00, 0x42, 0xC8)))
	// FC01: la respuesta (byte count 3) mide lo mismo que una petición
	e.do(a.FromClient(mbap(2, 1, 1, 0x00, 0x0A, 0x00, 0x13)))
	e.do(a.FromServer(mbap(2, 1, 1, 3, 0xCD, 0x6B, 0x05)))
	// Pipelining: dos peticiones en un mismo segmento
	e.do(a.FromClient(cat(mbap(3, 1, 4, 0x00, 0x00, 0x00, 0x01), mbap(4, 1, 3, 0xFF, 0xFF, 0x00, 0x01))))
	e.do(a.FromServer(mbap(3, 1, 4, 2, 0x01, 0xF4)))
	e.do(a.FromServer(mbap(4, 1, 0x83, 0x02))) // excepción
	// Mismo Transaction ID en otra conexión, dirección distinta
	e.do(a.FromClient(mbap(5, 1, 3, 0x00, 0xC8, 0x00, 0x01)))
	e.do(b.FromClient(mbap(5, 1, 3, 0x01, 0xF4, 0x00, 0x01)))
	e.do(b.FromServer(mbap(5, 1, 3, 2, 0x00, 0x02)))
	e.do(a.FromServer(mbap(5, 1, 3, 2, 0x00, 0x01)))
	// Escritura múltiple con valores
	e.do(a.FromClient(mbap(6, 1, 16, 0x00, 0x0A, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02)))
	e.do(a.FromServer(mbap(6, 1, 16, 0x00, 0x0A, 0x00, 0x02)))
	// Identificación del dispositivo (FC43/14), respuesta partida en 2 segmentos
	e.do(a.FromClient(mbap(7, 1, 0x2B, 0x0E, 0x01, 0x00)))
	devid := mbap(7, 1, 0x2B, 0x0E, 0x01, 0x81, 0x00, 0x00, 0x03,
		0x00, 0x04, 'A', 'C', 'M', 'E', 0x01, 0x05, 'R', 'T', 'U', '-', '9', 0x02, 0x04, 'v', '2', '.', '1')
	e.do(a.FromServer(devid[:12]))
	e.do(a.FromServer(devid[12:]))
	// Petición que nunca recibe respuesta
	e.do(a.FromClient(mbap(8, 1, 3, 0x00, 0x00, 0x00, 0x01)))
	w.Step = 6e9
	e.do(a.Close())
	return e.err
}

func rtu(b ...byte) []byte {
	c := modbus.CRC16(b)
	return append(b, byte(c), byte(c>>8))
}

func modbusRTU(w *pcapbuild.Writer) error {
	var e errs
	c := w.NewConn("192.168.1.10:41000", "192.168.1.50:4001")
	e.do(c.FromClient(rtu(17, 3, 0x00, 0x6B, 0x00, 0x03)))
	e.do(c.FromServer(rtu(17, 3, 6, 0x02, 0x2B, 0x00, 0x00, 0x00, 0x64)))
	e.do(c.FromClient(rtu(17, 5, 0x00, 0xAC, 0xFF, 0x00)))
	e.do(c.FromServer(rtu(17, 5, 0x00, 0xAC, 0xFF, 0x00)))
	return e.err
}

func modbusUDP(w *pcapbuild.Writer) error {
	var e errs
	e.do(w.UDP("192.168.1.10:41000", "192.168.1.60:502", mbap(1, 1, 4, 0x00, 0x00, 0x00, 0x02)))
	e.do(w.UDP("192.168.1.60:502", "192.168.1.10:41000", mbap(1, 1, 4, 4, 0x00, 0x7B, 0x01, 0xC8)))
	return e.err
}
