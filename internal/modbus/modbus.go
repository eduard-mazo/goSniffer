// Package modbus decodifica Modbus/TCP (MBAP + PDU) según Modbus Application
// Protocol Specification v1.1b3 y Modbus Messaging on TCP/IP v1.0b.
package modbus

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"time"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/filter"
	"iec104sniffer/internal/process"
	"iec104sniffer/internal/textout"
)

// Options configura el decodificador.
type Options struct {
	Units    filter.Ranges // Unit ID
	Funcs    filter.Ranges // código de función (sin bit de excepción)
	Addrs    filter.Ranges // direcciones de datos tocadas por la transacción
	Float32  string        // orden de bytes para float32 ("" = no mostrar)
	Int32    string        // orden de bytes para int32/uint32 ("" = no mostrar)
	MaxItems int           // máximo de registros/bits listados (0 = todos)
	Timeout  time.Duration // tiempo máximo de espera de respuesta
	RTU      bool          // Modbus RTU encapsulado en TCP/UDP (sin MBAP, con CRC)
	// Store recibe todos los valores leídos y escritos (sin aplicar los
	// filtros de visualización) y aporta el mapa de señales. nil = no se usa.
	Store   *process.Store
	UDP     bool // transporte UDP (solo afecta a las etiquetas)
	Compact bool
	Raw     bool
	Out     io.Writer
}

// ADU es una trama Modbus (MBAP o RTU).
type ADU struct {
	TransID, ProtoID, Length uint16
	Unit, Func               byte
	Data                     []byte // PDU sin el código de función
	Raw                      []byte
	RTU                      bool   // trama RTU (sin MBAP)
	CRC                      uint16 // CRC recibido (solo RTU)
	CRCOK                    bool
}

// Frame implementa tcpstream.Framer para Modbus/TCP usando la cabecera MBAP.
func Frame(buf []byte) (n, skip int) {
	if len(buf) < 6 {
		if len(buf) >= 4 && binary.BigEndian.Uint16(buf[2:4]) != 0 {
			return 0, 1
		}
		return 0, 0
	}
	if binary.BigEndian.Uint16(buf[2:4]) != 0 {
		return 0, 1
	}
	l := int(binary.BigEndian.Uint16(buf[4:6]))
	if l < 2 || l > 254 { // unit id + PDU (máx. 253)
		return 0, 1
	}
	if len(buf) < 8 {
		return 0, 0
	}
	if fc := buf[7]; fc == 0 || fc == 0x80 {
		return 0, 1
	}
	if len(buf) < 6+l {
		return 0, 0
	}
	return 6 + l, 0
}

// ParseADU decodifica la cabecera MBAP de una trama completa.
func ParseADU(b []byte) (*ADU, error) {
	if len(b) < 8 {
		return nil, fmt.Errorf("ADU too short (%d bytes)", len(b))
	}
	return &ADU{
		TransID: binary.BigEndian.Uint16(b[0:2]),
		ProtoID: binary.BigEndian.Uint16(b[2:4]),
		Length:  binary.BigEndian.Uint16(b[4:6]),
		Unit:    b[6],
		Func:    b[7],
		Data:    b[8:],
		Raw:     b,
	}, nil
}

type pkey struct {
	conn capture.ConnKey
	tid  uint16
}

type funcStats struct{ req, resp, exc uint64 }

type stats struct {
	requests, responses, exceptions uint64
	unmatched, noResponse, reused   uint64
	malformed, shown                uint64
	rttN                            uint64
	rttSum, rttMin, rttMax          time.Duration
	funcs                           map[byte]*funcStats
	excCodes                        map[byte]uint64
}

// Decoder implementa capture.Protocol para Modbus/TCP.
type Decoder struct {
	opt     Options
	pending map[pkey]*Request
	st      stats
}

// NewDecoder crea un decodificador Modbus/TCP.
func NewDecoder(o Options) *Decoder {
	if o.Out == nil {
		o.Out = os.Stdout
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	return &Decoder{
		opt:     o,
		pending: make(map[pkey]*Request),
		st:      stats{funcs: map[byte]*funcStats{}, excCodes: map[byte]uint64{}},
	}
}

// Name implementa capture.Protocol.
func (d *Decoder) Name() string {
	if d.opt.RTU {
		return "ModbusRTU"
	}
	return "Modbus"
}

// Frame implementa capture.Protocol.
func (d *Decoder) Frame(buf []byte) (int, int) {
	if d.opt.RTU {
		return RTUFrame(buf)
	}
	return Frame(buf)
}

// ResetConn descarta las transacciones pendientes de la conexión.
func (d *Decoder) ResetConn(c capture.ConnKey, _ bool) {
	for k := range d.pending {
		if k.conn == c {
			delete(d.pending, k)
		}
	}
}

// Tick informa de las peticiones que superaron el tiempo de espera.
func (d *Decoder) Tick(now time.Time) {
	for k, r := range d.pending {
		if now.Sub(r.Time) <= d.opt.Timeout {
			continue
		}
		delete(d.pending, k)
		d.st.noResponse++
		if !d.matchFilters(r.Unit, r.Func, r) {
			continue
		}
		tid := fmt.Sprintf("TID=0x%04X ", k.tid)
		if d.opt.RTU {
			tid = ""
		}
		textout.Event(d.opt.Out, now, r.Num, d.Name(), r.Src.String(), r.Dst.String(),
			fmt.Sprintf("⚠ no response after %s to request #%d (%sunit=%d FC%02d %s)",
				d.opt.Timeout, r.Num, tid, r.Unit, r.Func, FuncName(r.Func)))
	}
}

func (d *Decoder) fstats(fc byte) *funcStats {
	fc &= 0x7F
	s := d.st.funcs[fc]
	if s == nil {
		s = &funcStats{}
		d.st.funcs[fc] = s
	}
	return s
}

// isResponse decide el sentido: por código de excepción, por puerto del
// servidor o, si no se puede, por la existencia de una petición pendiente
// enviada desde el otro extremo con el mismo Transaction ID.
func (d *Decoder) isResponse(m *capture.Meta, a *ADU, k pkey) bool {
	if a.Func&0x80 != 0 {
		return true
	}
	switch m.Role {
	case capture.RoleToServer:
		return false
	case capture.RoleToClient:
		return true
	}
	if r := d.pending[k]; r != nil && r.Src != m.Src {
		return true
	}
	return false
}

// HandleFrame implementa capture.Protocol.
func (d *Decoder) HandleFrame(m *capture.Meta, frame []byte) {
	parse := ParseADU
	if d.opt.RTU {
		// RTU es estrictamente petición/respuesta: una transacción por conexión.
		parse = ParseRTU
	}
	a, err := parse(frame)
	if err != nil {
		d.st.malformed++
		textout.Event(d.opt.Out, m.Time, m.Num, d.Name(), m.Src.String(), m.Dst.String(), "⚠ "+err.Error())
		return
	}
	k := pkey{m.Conn, a.TransID}
	resp := d.isResponse(m, a, k)

	var (
		p     pdu
		req   *Request
		trans []textout.Row
	)
	if !resp {
		var r Request
		p, r = decodeRequest(a.Func, a.Data, &d.opt)
		r.Unit, r.Time, r.Num, r.Src, r.Dst = a.Unit, m.Time, m.Num, m.Src, m.Dst
		if old := d.pending[k]; old != nil {
			d.st.reused++
			if a.RTU {
				p.warn("new request while request #%d is still unanswered", old.Num)
			} else {
				p.warn("transaction ID 0x%04X reused while request #%d is still unanswered", a.TransID, old.Num)
			}
		}
		d.pending[k] = &r
		req = &r
		d.st.requests++
		d.fstats(a.Func).req++
	} else {
		req = d.pending[k]
		if req != nil {
			delete(d.pending, k)
			rtt := m.Time.Sub(req.Time)
			d.addRTT(rtt)
			trans = append(trans,
				textout.Row{Key: "Request In", Value: fmt.Sprintf("frame #%d", req.Num)},
				textout.Row{Key: "Response Time", Value: fmtDur(rtt)})
			if req.Unit != a.Unit {
				p.warn("unit ID %d does not match request unit ID %d", a.Unit, req.Unit)
			}
			if req.Func != a.Func&0x7F {
				p.warn("function code %d does not match request function code %d", a.Func&0x7F, req.Func)
			}
		} else {
			d.st.unmatched++
		}
		dec := decodeResponse(a.Func, a.Data, req, &d.opt)
		dec.warns = append(p.warns, dec.warns...)
		p = dec
		if req == nil {
			p.warns = append(p.warns, "no matching request seen (capture started mid-transaction or request lost)")
		}
		d.st.responses++
		if a.Func&0x80 != 0 {
			d.st.exceptions++
			d.fstats(a.Func).exc++
			if len(a.Data) > 0 {
				d.st.excCodes[a.Data[0]]++
			}
		} else {
			d.fstats(a.Func).resp++
		}
	}
	vals, named := d.values(m, a, resp, req)
	d.opt.Store.Annotate(vals)
	d.opt.Store.Record(vals)
	p.data = append(p.data, named...)

	if !a.RTU && a.Length != uint16(len(frame)-6) {
		p.warn("MBAP length %d does not match frame", a.Length)
	}
	if a.RTU && !a.CRCOK {
		p.warn("CRC mismatch: received 0x%04X, computed 0x%04X", a.CRC, CRC16(frame[:len(frame)-2]))
	}

	if !d.matchFilters(a.Unit, a.Func&0x7F, req) {
		return
	}
	d.st.shown++
	d.report(m, a, resp, p, trans).Write(d.opt.Out, d.opt.Compact, d.opt.Raw)
}

func (d *Decoder) matchFilters(unit, fc byte, req *Request) bool {
	o := &d.opt
	if !o.Units.Contains(uint64(unit)) || !o.Funcs.Contains(uint64(fc)) {
		return false
	}
	if o.Addrs.Active() && !req.overlaps(o.Addrs) {
		return false
	}
	return true
}

func (d *Decoder) addRTT(rtt time.Duration) {
	s := &d.st
	if s.rttN == 0 || rtt < s.rttMin {
		s.rttMin = rtt
	}
	if rtt > s.rttMax {
		s.rttMax = rtt
	}
	s.rttSum += rtt
	s.rttN++
}

func fmtDur(t time.Duration) string {
	return strconv.FormatFloat(float64(t.Microseconds())/1000, 'f', 3, 64) + " ms"
}

func (d *Decoder) report(m *capture.Meta, a *ADU, resp bool, p pdu, trans []textout.Row) *textout.Report {
	kind := "Request"
	if resp {
		kind = "Response"
		if a.Func&0x80 != 0 {
			kind = "Exception"
		}
	}
	summary := fmt.Sprintf("%-9s TID=0x%04X Unit=%d | FC%02d %s", kind, a.TransID, a.Unit, a.Func&0x7F, FuncName(a.Func))
	if a.RTU {
		summary = fmt.Sprintf("%-9s Unit=%d | FC%02d %s", kind, a.Unit, a.Func&0x7F, FuncName(a.Func))
	}
	if p.summary != "" {
		summary += " | " + p.summary
	}
	if len(trans) == 2 {
		summary += " | RTT " + trans[1].Value
	}

	fn := fmt.Sprintf("%02d – %s (%s)", a.Func&0x7F, FuncName(a.Func), kind)
	if a.Func&0x80 != 0 {
		fn = fmt.Sprintf("%d (0x%02X) – Exception to %s", a.Func, a.Func, FuncName(a.Func))
	}
	r := &textout.Report{
		Num:     m.Num,
		Time:    m.Time,
		Proto:   d.Name(),
		Src:     m.Src.String(),
		Dst:     m.Dst.String(),
		Dir:     m.DirLabel(),
		Summary: summary,
		Raw:     a.Raw,
		Sections: []textout.Section{
			{Title: "MBAP Header", Rows: []textout.Row{
				{Key: "Transaction ID", Value: fmt.Sprintf("%d (0x%04X)", a.TransID, a.TransID)},
				{Key: "Protocol ID", Value: fmt.Sprintf("%d", a.ProtoID)},
				{Key: "Length", Value: strconv.Itoa(int(a.Length))},
				{Key: "Unit ID", Value: strconv.Itoa(int(a.Unit))},
			}},
			{Title: "PDU", Rows: append([]textout.Row{{Key: "Function", Value: fn}}, p.rows...)},
		},
		Warnings: p.warns,
	}
	if a.RTU {
		crc := "valid"
		if !a.CRCOK {
			crc = "INVALID"
		}
		r.Sections[0] = textout.Section{Title: "RTU Frame", Rows: []textout.Row{
			{Key: "Slave Address", Value: strconv.Itoa(int(a.Unit))},
			{Key: "CRC", Value: fmt.Sprintf("0x%04X (%s)", a.CRC, crc)},
		}}
	}
	if len(p.data) > 0 {
		r.Sections = append(r.Sections, textout.Section{Title: "Data", Rows: p.data, Compact: true})
	}
	if len(trans) > 0 {
		r.Sections = append(r.Sections, textout.Section{Title: "Transaction", Rows: trans})
	}
	return r
}

// Summary implementa capture.Protocol.
func (d *Decoder) Summary(w io.Writer) {
	s := &d.st
	transport := "TCP"
	if d.opt.UDP {
		transport = "UDP"
	}
	if d.opt.RTU {
		fmt.Fprintf(w, "Modbus RTU over %s summary\n", transport)
	} else {
		fmt.Fprintf(w, "Modbus/%s summary\n", transport)
	}
	fmt.Fprintf(w, "   %-26s%d\n", "Requests:", s.requests)
	fmt.Fprintf(w, "   %-26s%d (exceptions: %d)\n", "Responses:", s.responses, s.exceptions)
	fmt.Fprintf(w, "   %-26s%d\n", "Shown after filters:", s.shown)
	fmt.Fprintf(w, "   %-26s%d\n", "Unmatched responses:", s.unmatched)
	fmt.Fprintf(w, "   %-26s%d\n", "Requests timed out:", s.noResponse)
	fmt.Fprintf(w, "   %-26s%d\n", "Pending at end:", len(d.pending))
	fmt.Fprintf(w, "   %-26s%d\n", "Transaction ID reuse:", s.reused)
	if s.rttN > 0 {
		fmt.Fprintf(w, "   %-26smin %s / avg %s / max %s\n", "Response time:",
			fmtDur(s.rttMin), fmtDur(s.rttSum/time.Duration(s.rttN)), fmtDur(s.rttMax))
	}
	if len(s.funcs) > 0 {
		fmt.Fprintf(w, "   %-36s %8s %8s %8s\n", "Function", "Req", "Resp", "Exc")
		fcs := make([]int, 0, len(s.funcs))
		for fc := range s.funcs {
			fcs = append(fcs, int(fc))
		}
		sort.Ints(fcs)
		for _, fc := range fcs {
			f := s.funcs[byte(fc)]
			fmt.Fprintf(w, "   %-36s %8d %8d %8d\n", fmt.Sprintf("%02d %s", fc, FuncName(byte(fc))), f.req, f.resp, f.exc)
		}
	}
	if len(s.excCodes) > 0 {
		fmt.Fprintln(w, "   Exception codes:")
		cs := make([]int, 0, len(s.excCodes))
		for c := range s.excCodes {
			cs = append(cs, int(c))
		}
		sort.Ints(cs)
		for _, c := range cs {
			fmt.Fprintf(w, "      %-36s %8d\n", fmt.Sprintf("%02d %s", c, ExceptionName(byte(c))), s.excCodes[byte(c)])
		}
	}
}
