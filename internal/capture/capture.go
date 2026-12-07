// Package capture lee paquetes (en vivo o desde fichero), extrae los segmentos
// TCP de los puertos de interés, los reensambla y entrega tramas completas a
// un decodificador de protocolo. Todo el procesamiento ocurre en una única
// goroutine, de modo que la salida respeta el orden de captura y el estado de
// sesión (secuencias IEC 104, transacciones Modbus) no tiene carreras.
package capture

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"iec104sniffer/internal/tcpstream"
	"iec104sniffer/internal/textout"
)

// ErrTimeout lo devuelve una Source en vivo cuando no llegó ningún paquete en
// el intervalo de lectura; permite revisar la cancelación y los temporizadores.
var ErrTimeout = errors.New("timeout de lectura")

// Source es un origen de paquetes (pcap en vivo o fichero pcap/pcapng).
type Source interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
	Close() error
}

// StatsSource es implementada por las fuentes que informan de pérdidas.
type StatsSource interface {
	Stats() string
}

// Role indica el sentido de un segmento respecto al servidor (esclavo/estación
// controlada), que es quien escucha en el puerto del protocolo.
type Role int

const (
	RoleUnknown  Role = iota
	RoleToServer      // Master → Slave (petición / dirección de control)
	RoleToClient      // Slave → Master (respuesta / dirección de monitorización)
)

// ConnKey identifica una conexión TCP independientemente del sentido.
type ConnKey struct{ Client, Server netip.AddrPort }

func (c ConnKey) String() string { return c.Client.String() + " ↔ " + c.Server.String() }

// Meta acompaña a cada trama entregada al decodificador.
type Meta struct {
	Num      uint64 // número del paquete que completó la trama (1 = primero)
	Time     time.Time
	Src, Dst netip.AddrPort
	Role     Role
	Conn     ConnKey
	Local    string // "TX" / "RX" respecto a la IP local, o vacío
}

// FromServer indica si la trama la envió el servidor (esclavo).
func (m *Meta) FromServer() bool { return m.Src == m.Conn.Server }

// DirLabel devuelve una etiqueta legible del sentido.
func (m *Meta) DirLabel() string {
	var parts []string
	if m.Local != "" {
		parts = append(parts, m.Local)
	}
	switch m.Role {
	case RoleToServer:
		parts = append(parts, "Master → Slave")
	case RoleToClient:
		parts = append(parts, "Slave → Master")
	}
	return strings.Join(parts, " · ")
}

// Protocol es implementado por cada decodificador.
type Protocol interface {
	Name() string
	// Frame es el tcpstream.Framer del protocolo.
	Frame(buf []byte) (n, skip int)
	HandleFrame(m *Meta, frame []byte)
	// ResetConn se invoca al abrirse (SYN, opened=true) o abortarse (RST,
	// opened=false) una conexión.
	ResetConn(c ConnKey, opened bool)
	// Tick permite gestionar temporizadores (p.ej. peticiones sin respuesta).
	Tick(now time.Time)
	// Summary escribe las estadísticas finales.
	Summary(w io.Writer)
}

// Config configura el motor de captura.
type Config struct {
	Ports    []uint16     // puertos del servidor (p.ej. 2404, 502)
	UDP      bool         // transporte UDP (un datagrama = una o más tramas) en lugar de TCP
	Targets  []netip.Addr // si no está vacío, solo tráfico con estos hosts
	LocalIP  netip.Addr   // opcional, para etiquetar TX/RX
	ShowAcks bool         // mostrar ACK puros
	Raw      bool         // volcar bytes descartados
	Out      io.Writer
	// SummaryOut recibe el resumen final (nil = Out). Permite descartar la
	// salida por trama (--quiet) y conservar el resumen.
	SummaryOut io.Writer
	// Flush se llama tras cada paquete (útil en vivo con salida con búfer).
	Flush func()
	// IdleTimeout elimina flujos inactivos para acotar memoria.
	IdleTimeout time.Duration
	// ReorderHold es el tiempo que se espera a un segmento TCP retrasado antes
	// de declarar un hueco (0 = 500 ms; negativo = sin reordenación).
	ReorderHold time.Duration
}

// Stats son contadores del motor.
type Stats struct {
	Packets         uint64
	NotTCP          uint64
	Filtered        uint64
	Segments        uint64 // segmentos TCP / datagramas UDP aceptados
	PayloadBytes    uint64
	Retransmissions uint64
	OutOfOrder      uint64 // segmentos recolocados en orden
	Fragments       uint64 // fragmentos IPv4 recibidos
	Reassembled     uint64 // datagramas IPv4 reconstruidos
	BadFragments    uint64
	Gaps            uint64
	GapBytes        uint64
	DiscardedBytes  uint64
	Frames          uint64
	DecodeErrors    uint64
	Truncated       uint64 // paquetes truncados por snaplen
}

// Engine procesa paquetes y los envía al Protocol.
type Engine struct {
	cfg       Config
	proto     Protocol
	ports     map[uint16]bool
	targets   map[netip.Addr]bool
	rs        *tcpstream.Reassembler
	stats     Stats
	lastSweep time.Time
	lastTime  time.Time // marca de tiempo del último paquete
	parser    *packetParser
}

// NewEngine crea un motor para un protocolo.
func NewEngine(cfg Config, p Protocol) *Engine {
	if cfg.Out == nil {
		cfg.Out = os.Stdout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 10 * time.Minute
	}
	e := &Engine{
		cfg:     cfg,
		proto:   p,
		ports:   make(map[uint16]bool),
		targets: make(map[netip.Addr]bool),
		rs:      tcpstream.New(p.Frame, 1<<16),
		parser:  newPacketParser(),
	}
	switch {
	case cfg.ReorderHold < 0:
		e.rs.HoldTime = 0
	case cfg.ReorderHold > 0:
		e.rs.HoldTime = cfg.ReorderHold
	}
	for _, port := range cfg.Ports {
		e.ports[port] = true
	}
	for _, t := range cfg.Targets {
		e.targets[t.Unmap()] = true
	}
	return e
}

// Stats devuelve una copia de los contadores.
func (e *Engine) Stats() Stats { return e.stats }

// Run lee de src hasta EOF, error o cancelación del contexto.
func (e *Engine) Run(ctx context.Context, src Source) error {
	lt := src.LinkType()
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		data, ci, err := src.ReadPacketData()
		if err != nil {
			if errors.Is(err, ErrTimeout) {
				now := time.Now()
				e.flushHeld(now)
				e.proto.Tick(now)
				e.flush()
				continue
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		e.HandlePacket(data, ci, lt)
		e.flush()
	}
}

func (e *Engine) flush() {
	if e.cfg.Flush != nil {
		e.cfg.Flush()
	}
}

// HandlePacket procesa un paquete de la capa de enlace indicada.
func (e *Engine) HandlePacket(data []byte, ci gopacket.CaptureInfo, lt layers.LinkType) {
	e.stats.Packets++
	num := e.stats.Packets
	ts := ci.Timestamp

	seg, st := e.parser.parse(data, lt, ts)
	switch st {
	case parsedFragment:
		return
	case parsedBadFrag:
		e.stats.BadFragments++
		return
	case parsedOther:
		e.stats.NotTCP++
		return
	}
	if !e.match(seg) {
		e.stats.Filtered++
		return
	}
	e.stats.Segments++
	e.stats.PayloadBytes += uint64(len(seg.payload))
	if ci.CaptureLength < ci.Length {
		e.stats.Truncated++
	}
	m := e.meta(seg.src, seg.dst, ts, num)

	if seg.udp {
		e.handleDatagram(&m, seg.payload)
	} else {
		e.handleSegment(&m, seg)
	}

	e.lastTime = ts
	if ts.Sub(e.lastSweep) > 30*time.Second {
		e.rs.Expire(ts.Add(-e.cfg.IdleTimeout))
		e.parser.expire(ts.Add(-30 * time.Second))
		e.lastSweep = ts
	}
	e.flushHeld(ts)
	e.proto.Tick(ts)
}

func (e *Engine) meta(src, dst netip.AddrPort, ts time.Time, num uint64) Meta {
	m := Meta{Num: num, Time: ts, Src: src, Dst: dst}
	m.Role, m.Conn = e.role(src, dst)
	if e.cfg.LocalIP.IsValid() {
		switch e.cfg.LocalIP {
		case src.Addr():
			m.Local = "TX"
		case dst.Addr():
			m.Local = "RX"
		}
	}
	return m
}

// handleDatagram corta un datagrama UDP en tramas (sin estado entre datagramas).
func (e *Engine) handleDatagram(m *Meta, p []byte) {
	for len(p) > 0 {
		n, skip := e.proto.Frame(p)
		switch {
		case skip > 0:
			e.discarded(m, p[:min(skip, len(p))], "UDP")
			p = p[min(skip, len(p)):]
		case n > 0 && n <= len(p):
			e.stats.Frames++
			e.proto.HandleFrame(m, append([]byte(nil), p[:n]...))
			p = p[n:]
		default:
			e.stats.DiscardedBytes += uint64(len(p))
			e.eventProto(m, "UDP", fmt.Sprintf("⚠ datagram ends with %d bytes of incomplete frame", len(p)))
			return
		}
	}
}

func (e *Engine) handleSegment(m *Meta, seg *segment) {
	if seg.syn {
		e.proto.ResetConn(m.Conn, true)
		msg := "[SYN] connection request"
		if seg.ack {
			msg = "[SYN, ACK] connection accepted"
		}
		e.event(m, msg)
	}

	// Un ACK que confirma datos posteriores a un hueco pendiente en el sentido
	// contrario demuestra que la pérdida es de la captura, no desorden.
	if seg.ack {
		if fr, ok := e.rs.Acked(tcpstream.Key{Src: seg.dst, Dst: seg.src}, seg.ackNum); ok {
			e.deliverHeld(fr)
		}
	}
	e.rs.PacketNum = m.Num
	res := e.rs.Segment(tcpstream.Key{Src: seg.src, Dst: seg.dst}, m.Time, seg.seq, seg.syn, seg.fin, seg.rst, seg.payload)
	if res.Retransmission {
		e.stats.Retransmissions++
		e.event(m, fmt.Sprintf("[TCP Retransmission] %d bytes already seen (ignored)", len(seg.payload)))
	}
	if res.OutOfOrder {
		e.stats.OutOfOrder++
		e.event(m, "[TCP Out-Of-Order] late segment filled a hole – stream reordered")
	}
	e.deliver(m, res)

	switch {
	case seg.rst:
		e.event(m, "[RST] connection aborted")
		e.rs.Close(seg.src, seg.dst)
		e.proto.ResetConn(m.Conn, false)
	case seg.fin:
		e.event(m, "[FIN] connection close")
	case e.cfg.ShowAcks && !seg.syn && len(seg.payload) == 0:
		e.event(m, "[ACK]")
	}
	if res.Leftover > 0 {
		e.event(m, fmt.Sprintf("⚠ stream closed with %d bytes of incomplete frame", res.Leftover))
	}
}

// deliver informa de huecos/descartes y entrega las tramas al protocolo.
func (e *Engine) deliver(m *Meta, res tcpstream.Result) {
	if res.GapBytes > 0 {
		e.stats.Gaps++
		e.stats.GapBytes += uint64(res.GapBytes)
		e.event(m, fmt.Sprintf("⚠ [TCP gap] %d bytes missing in capture (lost segment) – resynchronizing", res.GapBytes))
	}
	if len(res.Discarded) > 0 {
		e.discarded(m, res.Discarded, "TCP")
	}
	for _, f := range res.Frames {
		e.stats.Frames++
		e.proto.HandleFrame(m, f)
	}
}

func (e *Engine) discarded(m *Meta, b []byte, proto string) {
	e.stats.DiscardedBytes += uint64(len(b))
	msg := fmt.Sprintf("⚠ discarded %d bytes not matching %s framing", len(b), e.proto.Name())
	if e.cfg.Raw {
		msg += ": " + textout.Flat(b)
	}
	e.eventProto(m, proto, msg)
}

// flushHeld libera los segmentos retenidos cuyo hueco no se completó a tiempo.
func (e *Engine) flushHeld(now time.Time) {
	for _, fr := range e.rs.Flush(now) {
		e.deliverHeld(fr)
	}
}

// deliverHeld entrega lo liberado de la cola de reordenación con la marca de
// tiempo y el número de trama originales.
func (e *Engine) deliverHeld(fr tcpstream.FlushResult) {
	m := e.meta(fr.Key.Src, fr.Key.Dst, fr.Time, fr.Num)
	e.deliver(&m, fr.Result)
}

func (e *Engine) event(m *Meta, msg string) { e.eventProto(m, "TCP", msg) }

func (e *Engine) eventProto(m *Meta, proto string, msg string) {
	textout.Event(e.cfg.Out, m.Time, m.Num, proto, m.Src.String(), m.Dst.String(), msg)
}

func (e *Engine) match(s *segment) bool {
	if s.udp != e.cfg.UDP {
		return false
	}
	if !e.ports[s.src.Port()] && !e.ports[s.dst.Port()] {
		return false
	}
	if len(e.targets) > 0 && !e.targets[s.src.Addr()] && !e.targets[s.dst.Addr()] {
		return false
	}
	return true
}

func (e *Engine) role(src, dst netip.AddrPort) (Role, ConnKey) {
	sp, dp := e.ports[src.Port()], e.ports[dst.Port()]
	switch {
	case dp && !sp:
		return RoleToServer, ConnKey{Client: src, Server: dst}
	case sp && !dp:
		return RoleToClient, ConnKey{Client: dst, Server: src}
	case sp && dp:
		// Ambos puertos configurados: se asume que el menor es el servidor.
		if dst.Port() < src.Port() {
			return RoleToServer, ConnKey{Client: src, Server: dst}
		}
		if src.Port() < dst.Port() {
			return RoleToClient, ConnKey{Client: dst, Server: src}
		}
	}
	// Indeterminado: clave canónica estable.
	if src.Compare(dst) < 0 {
		return RoleUnknown, ConnKey{Client: src, Server: dst}
	}
	return RoleUnknown, ConnKey{Client: dst, Server: src}
}

// Finish escribe las estadísticas del motor y del protocolo.
func (e *Engine) Finish(src Source) {
	// Liberar lo retenido esperando reordenación (fin de captura).
	e.flushHeld(e.lastTime.Add(time.Duration(1 << 62)))
	w := e.cfg.Out
	if e.cfg.SummaryOut != nil {
		w = e.cfg.SummaryOut
	}
	e.stats.Fragments = e.parser.Fragments
	e.stats.Reassembled = e.parser.Reassembled
	s := e.stats
	fmt.Fprintln(w, "\n"+strings.Repeat("=", 60))
	fmt.Fprintln(w, "Capture summary")
	fmt.Fprintf(w, "   %-26s%d\n", "Packets read:", s.Packets)
	unit := "TCP segments analysed:"
	if e.cfg.UDP {
		unit = "UDP datagrams analysed:"
	}
	fmt.Fprintf(w, "   %-26s%d\n", unit, s.Segments)
	fmt.Fprintf(w, "   %-26s%d\n", "Application bytes:", s.PayloadBytes)
	fmt.Fprintf(w, "   %-26s%d\n", "Frames reassembled:", s.Frames)
	if !e.cfg.UDP {
		fmt.Fprintf(w, "   %-26s%d\n", "TCP retransmissions:", s.Retransmissions)
		fmt.Fprintf(w, "   %-26s%d\n", "TCP out-of-order fixed:", s.OutOfOrder)
		fmt.Fprintf(w, "   %-26s%d (%d bytes)\n", "TCP gaps (capture loss):", s.Gaps, s.GapBytes)
	}
	if s.Fragments > 0 {
		fmt.Fprintf(w, "   %-26s%d fragments → %d datagrams (%d rejected)\n", "IPv4 fragments:", s.Fragments, s.Reassembled, s.BadFragments)
	}
	fmt.Fprintf(w, "   %-26s%d\n", "Discarded bytes:", s.DiscardedBytes)
	if s.Truncated > 0 {
		fmt.Fprintf(w, "   %-26s%d (increase --snaplen)\n", "Truncated packets:", s.Truncated)
	}
	if ss, ok := src.(StatsSource); ok {
		if st := ss.Stats(); st != "" {
			fmt.Fprintf(w, "   %-26s%s\n", "Capture driver:", st)
		}
	}
	e.proto.Summary(w)
	e.flush()
}

// ---------------------------------------------------------------------------
// Fuente de fichero

type fileSource struct {
	f interface {
		ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
		LinkType() layers.LinkType
	}
	c io.Closer
}

func (s *fileSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return s.f.ReadPacketData()
}
func (s *fileSource) LinkType() layers.LinkType { return s.f.LinkType() }
func (s *fileSource) Close() error {
	if s.c != nil {
		return s.c.Close()
	}
	return nil
}

// OpenFile abre un fichero pcap o pcapng (detección automática).
func OpenFile(path string) (Source, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	src, err := NewReaderSource(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	src.(*fileSource).c = f
	return src, nil
}

// NewReaderSource lee pcap/pcapng desde un io.Reader.
func NewReaderSource(r io.Reader) (Source, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("no se pudo leer la cabecera: %w", err)
	}
	if bytes.Equal(magic, []byte{0x0A, 0x0D, 0x0D, 0x0A}) {
		ng, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, err
		}
		return &fileSource{f: ng}, nil
	}
	rd, err := pcapgo.NewReader(br)
	if err != nil {
		return nil, err
	}
	return &fileSource{f: rd}, nil
}

// BuildBPF construye el filtro BPF para captura en vivo. Devuelve el filtro con
// soporte de VLAN (802.1Q) y el filtro básico como alternativa para tipos de
// enlace donde "vlan" no es aplicable.
func BuildBPF(udp bool, ports []uint16, targets []netip.Addr, extra string) (withVLAN, plain string) {
	ps := make([]string, 0, len(ports))
	sorted := append([]uint16(nil), ports...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for _, p := range sorted {
		ps = append(ps, fmt.Sprintf("port %d", p))
	}
	proto := "tcp"
	if udp {
		proto = "udp"
	}
	return buildBPF(proto, ps, targets, extra)
}

// BuildRecordBPF construye el filtro de la grabación en bruto: TCP y UDP en
// los puertos indicados (más sus fragmentos IPv4). Sin puertos, todo el
// tráfico IP (filtrado solo por hosts y la expresión extra).
func BuildRecordBPF(ports []uint16, targets []netip.Addr, extra string) (withVLAN, plain string) {
	ps := make([]string, 0, len(ports))
	sorted := append([]uint16(nil), ports...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for _, p := range sorted {
		ps = append(ps, fmt.Sprintf("port %d", p))
	}
	if len(ps) == 0 {
		return buildBPF("ip or ip6", nil, targets, extra)
	}
	return buildBPF("(tcp or udp)", ps, targets, extra)
}

func buildBPF(proto string, ps []string, targets []netip.Addr, extra string) (withVLAN, plain string) {
	// Los fragmentos IPv4 no iniciales no llevan puertos: se capturan todos
	// los del protocolo para poder reensamblarlos.
	base := "((" + proto + " and (" + strings.Join(ps, " or ") + ")) or (" + proto + " and ip[6:2] & 0x1fff != 0))"
	if len(ps) == 0 {
		base = "(" + proto + ")"
	}
	if len(targets) > 0 {
		hs := make([]string, 0, len(targets))
		for _, t := range targets {
			hs = append(hs, "host "+t.String())
		}
		base += " and (" + strings.Join(hs, " or ") + ")"
	}
	if strings.TrimSpace(extra) != "" {
		base += " and (" + extra + ")"
	}
	return fmt.Sprintf("(%s) or (vlan and %s)", base, base), base
}
