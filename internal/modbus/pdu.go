package modbus

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"iec104sniffer/internal/filter"
	"iec104sniffer/internal/textout"
)

// Request guarda lo necesario de una petición para interpretar su respuesta.
type Request struct {
	Unit, Func  byte
	Addr, Qty   uint16 // rango leído/escrito
	HasRange    bool
	WAddr, WQty uint16 // rango escrito en FC 23
	HasWRange   bool
	MEI         byte
	Sub         uint16 // subfunción de diagnóstico
	Time        time.Time
	Num         uint64
	Src, Dst    netip.AddrPort
}

// overlaps indica si la petición toca alguna dirección del filtro.
func (r *Request) overlaps(f filter.Ranges) bool {
	if r == nil {
		return false
	}
	if r.HasRange && r.Qty > 0 && f.Overlaps(uint64(r.Addr), uint64(r.Addr)+uint64(r.Qty)-1) {
		return true
	}
	return r.HasWRange && r.WQty > 0 && f.Overlaps(uint64(r.WAddr), uint64(r.WAddr)+uint64(r.WQty)-1)
}

// pdu es el resultado de decodificar una PDU.
type pdu struct {
	summary string
	rows    []textout.Row // sección PDU
	data    []textout.Row // valores (también en modo compacto)
	warns   []string
}

func (p *pdu) row(k, v string) { p.rows = append(p.rows, textout.Row{Key: k, Value: v}) }
func (p *pdu) item(v string)   { p.data = append(p.data, textout.Row{Value: v}) }
func (p *pdu) warn(format string, args ...any) {
	p.warns = append(p.warns, fmt.Sprintf(format, args...))
}

// need comprueba la longitud de los datos; si no es válida añade un aviso.
func (p *pdu) need(d []byte, n int, exact bool) bool {
	if len(d) < n || (exact && len(d) != n) {
		cmp := "at least"
		if exact {
			cmp = "exactly"
		}
		p.warn("malformed PDU: expected %s %d data bytes, got %d", cmp, n, len(d))
		if len(d) > 0 {
			p.row("Raw Data", textout.Flat(d))
		}
		return false
	}
	return true
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

func addrStr(a uint16) string { return fmt.Sprintf("%d (0x%04X)", a, a) }
func u8Str(b byte) string     { return strconv.Itoa(int(b)) }
func u16Str(v uint16) string  { return strconv.Itoa(int(v)) }

func coilValue(v uint16) string {
	switch v {
	case 0xFF00:
		return "ON (0xFF00)"
	case 0x0000:
		return "OFF (0x0000)"
	}
	return fmt.Sprintf("INVALID (0x%04X)", v)
}

func checkRange(p *pdu, addr, qty uint16) {
	if int(addr)+int(qty) > 0x10000 {
		p.warn("address range %d..%d exceeds 65535", addr, int(addr)+int(qty)-1)
	}
}

func checkQty(p *pdu, qty uint16, limit int) {
	if qty < 1 || int(qty) > limit {
		p.warn("quantity %d out of range 1..%d", qty, limit)
	}
}

// ---------------------------------------------------------------------------
// Peticiones

func decodeRequest(fc byte, d []byte, o *Options) (pdu, Request) {
	var p pdu
	req := Request{Func: fc}
	switch fc {
	case FuncReadCoils, FuncReadDiscreteInputs, FuncReadHoldingRegisters, FuncReadInputRegisters:
		if !p.need(d, 4, true) {
			break
		}
		addr, qty := be16(d), be16(d[2:])
		req.Addr, req.Qty, req.HasRange = addr, qty, true
		label, limit := "Quantity of Coils", 2000
		switch fc {
		case FuncReadDiscreteInputs:
			label = "Quantity of Inputs"
		case FuncReadHoldingRegisters, FuncReadInputRegisters:
			label, limit = "Quantity of Registers", 125
		}
		p.row("Start Address", addrStr(addr))
		p.row(label, u16Str(qty))
		checkQty(&p, qty, limit)
		checkRange(&p, addr, qty)
		p.summary = fmt.Sprintf("addr=%d qty=%d", addr, qty)

	case FuncWriteSingleCoil:
		if !p.need(d, 4, true) {
			break
		}
		addr, val := be16(d), be16(d[2:])
		req.Addr, req.Qty, req.HasRange = addr, 1, true
		p.row("Output Address", addrStr(addr))
		p.row("Output Value", coilValue(val))
		if val != 0xFF00 && val != 0 {
			p.warn("illegal coil value 0x%04X (must be 0xFF00 or 0x0000)", val)
		}
		p.item(fmt.Sprintf("%-8s %s", fmt.Sprintf("[%d]", addr), coilValue(val)))
		p.summary = fmt.Sprintf("addr=%d %s", addr, coilValue(val))

	case FuncWriteSingleRegister:
		if !p.need(d, 4, true) {
			break
		}
		addr, val := be16(d), be16(d[2:])
		req.Addr, req.Qty, req.HasRange = addr, 1, true
		p.row("Register Address", addrStr(addr))
		p.row("Register Value", fmt.Sprintf("%d (0x%04X)", val, val))
		p.data = o.regRows(d[2:4], addr, true)
		p.summary = fmt.Sprintf("addr=%d value=%d", addr, val)

	case FuncReadExceptionStatus, FuncGetCommEventCounter, FuncGetCommEventLog, FuncReportServerID:
		if len(d) != 0 {
			p.warn("unexpected %d data bytes in request", len(d))
			p.row("Raw Data", textout.Flat(d))
		}

	case FuncDiagnostics:
		if !p.need(d, 2, false) {
			break
		}
		req.Sub = be16(d)
		diagRows(&p, d)

	case FuncWriteMultipleCoils:
		if !p.need(d, 5, false) {
			break
		}
		addr, qty, bc, vals := be16(d), be16(d[2:]), d[4], d[5:]
		req.Addr, req.Qty, req.HasRange = addr, qty, true
		p.row("Start Address", addrStr(addr))
		p.row("Quantity of Outputs", u16Str(qty))
		p.row("Byte Count", u8Str(bc))
		checkQty(&p, qty, 1968)
		checkRange(&p, addr, qty)
		if int(bc) != (int(qty)+7)/8 {
			p.warn("byte count %d does not match quantity %d (expected %d)", bc, qty, (int(qty)+7)/8)
		}
		if len(vals) != int(bc) {
			p.warn("byte count %d but %d value bytes present", bc, len(vals))
		}
		p.data = o.bitRows(vals, min(int(qty), len(vals)*8), addr, true)
		p.summary = fmt.Sprintf("addr=%d qty=%d", addr, qty)

	case FuncWriteMultipleRegs:
		if !p.need(d, 5, false) {
			break
		}
		addr, qty, bc, vals := be16(d), be16(d[2:]), d[4], d[5:]
		req.Addr, req.Qty, req.HasRange = addr, qty, true
		p.row("Start Address", addrStr(addr))
		p.row("Quantity of Registers", u16Str(qty))
		p.row("Byte Count", u8Str(bc))
		checkQty(&p, qty, 123)
		checkRange(&p, addr, qty)
		if int(bc) != 2*int(qty) {
			p.warn("byte count %d does not match quantity %d (expected %d)", bc, qty, 2*int(qty))
		}
		if len(vals) != int(bc) {
			p.warn("byte count %d but %d value bytes present", bc, len(vals))
		}
		p.data = o.regRows(vals, addr, true)
		p.summary = fmt.Sprintf("addr=%d qty=%d", addr, qty)

	case FuncReadFileRecord:
		if !p.need(d, 1, false) {
			break
		}
		bc, subs := d[0], d[1:]
		p.row("Byte Count", u8Str(bc))
		if len(subs) != int(bc) {
			p.warn("byte count %d but %d bytes present", bc, len(subs))
		}
		if len(subs)%7 != 0 {
			p.warn("sub-requests must be 7 bytes each (%d bytes)", len(subs))
		}
		for i, n := 0, 1; i+7 <= len(subs); i, n = i+7, n+1 {
			ref, file, rec, length := subs[i], be16(subs[i+1:]), be16(subs[i+3:]), be16(subs[i+5:])
			p.item(fmt.Sprintf("Sub-request %d: ref=%d file=%d record=%d length=%d", n, ref, file, rec, length))
			if ref != 6 {
				p.warn("sub-request %d: reference type %d (must be 6)", n, ref)
			}
		}
		p.summary = fmt.Sprintf("%d sub-requests", len(subs)/7)

	case FuncWriteFileRecord:
		if !p.need(d, 1, false) {
			break
		}
		fileRecords(&p, d, o)

	case FuncMaskWriteRegister:
		if !p.need(d, 6, true) {
			break
		}
		maskRows(&p, d)
		req.Addr, req.Qty, req.HasRange = be16(d), 1, true

	case FuncReadWriteMultipleRegs:
		if !p.need(d, 9, false) {
			break
		}
		raddr, rqty, waddr, wqty, bc, vals := be16(d), be16(d[2:]), be16(d[4:]), be16(d[6:]), d[8], d[9:]
		req.Addr, req.Qty, req.HasRange = raddr, rqty, true
		req.WAddr, req.WQty, req.HasWRange = waddr, wqty, true
		p.row("Read Start Address", addrStr(raddr))
		p.row("Quantity to Read", u16Str(rqty))
		p.row("Write Start Address", addrStr(waddr))
		p.row("Quantity to Write", u16Str(wqty))
		p.row("Write Byte Count", u8Str(bc))
		checkQty(&p, rqty, 125)
		checkQty(&p, wqty, 121)
		checkRange(&p, raddr, rqty)
		checkRange(&p, waddr, wqty)
		if int(bc) != 2*int(wqty) {
			p.warn("write byte count %d does not match quantity %d (expected %d)", bc, wqty, 2*int(wqty))
		}
		if len(vals) != int(bc) {
			p.warn("byte count %d but %d value bytes present", bc, len(vals))
		}
		p.data = o.regRows(vals, waddr, true)
		p.summary = fmt.Sprintf("read addr=%d qty=%d, write addr=%d qty=%d", raddr, rqty, waddr, wqty)

	case FuncReadFIFOQueue:
		if !p.need(d, 2, true) {
			break
		}
		addr := be16(d)
		req.Addr, req.Qty, req.HasRange = addr, 1, true
		p.row("FIFO Pointer Address", addrStr(addr))
		p.summary = fmt.Sprintf("addr=%d", addr)

	case FuncEncapsulatedInterface:
		if !p.need(d, 1, false) {
			break
		}
		req.MEI = d[0]
		switch d[0] {
		case 0x0E:
			p.row("MEI Type", "14 (0x0E) Read Device Identification")
			if !p.need(d, 3, true) {
				break
			}
			p.row("Read Device ID Code", fmt.Sprintf("%d (%s)", d[1], orUnknown(devIDCodes[d[1]])))
			p.row("Object ID", fmt.Sprintf("%d (%s)", d[2], devIDObjectName(d[2])))
			p.summary = fmt.Sprintf("Read Device Identification code=%d object=%d", d[1], d[2])
		default:
			meiRaw(&p, d)
		}

	default:
		if len(d) > 0 {
			p.row("Data", textout.Flat(d))
		}
	}
	return p, req
}

// ---------------------------------------------------------------------------
// Respuestas

// decodeResponse decodifica una respuesta. req es la petición asociada (puede ser nil).
func decodeResponse(fc byte, d []byte, req *Request, o *Options) pdu {
	var p pdu
	if fc&0x80 != 0 {
		if !p.need(d, 1, true) {
			return p
		}
		p.row("Exception Code", fmt.Sprintf("%d (0x%02X) %s", d[0], d[0], ExceptionName(d[0])))
		p.summary = fmt.Sprintf("EXCEPTION %d %s", d[0], ExceptionName(d[0]))
		return p
	}
	known := req != nil && req.Func == fc && req.HasRange
	var start, qty uint16
	if known {
		start, qty = req.Addr, req.Qty
	}

	switch fc {
	case FuncReadCoils, FuncReadDiscreteInputs:
		if !p.need(d, 1, false) {
			break
		}
		bc, vals := d[0], d[1:]
		p.row("Byte Count", u8Str(bc))
		if len(vals) != int(bc) {
			p.warn("byte count %d but %d value bytes present", bc, len(vals))
		}
		count := len(vals) * 8
		if known {
			if exp := (int(qty) + 7) / 8; int(bc) != exp {
				p.warn("byte count %d does not match requested quantity %d (expected %d)", bc, qty, exp)
			}
			count = min(int(qty), count)
		}
		p.data = o.bitRows(vals, count, start, known)
		what := "coils"
		if fc == FuncReadDiscreteInputs {
			what = "inputs"
		}
		p.summary = fmt.Sprintf("%d %s", count, what)

	case FuncReadHoldingRegisters, FuncReadInputRegisters, FuncReadWriteMultipleRegs:
		if !p.need(d, 1, false) {
			break
		}
		bc, vals := d[0], d[1:]
		p.row("Byte Count", u8Str(bc))
		if len(vals) != int(bc) {
			p.warn("byte count %d but %d value bytes present", bc, len(vals))
		}
		if bc%2 != 0 {
			p.warn("odd byte count %d for register data", bc)
		}
		if known && int(bc) != 2*int(qty) {
			p.warn("byte count %d does not match requested quantity %d (expected %d)", bc, qty, 2*int(qty))
		}
		p.data = o.regRows(vals, start, known)
		p.summary = fmt.Sprintf("%d registers", len(vals)/2)

	case FuncWriteSingleCoil, FuncWriteSingleRegister, FuncDiagnostics, FuncMaskWriteRegister, FuncWriteFileRecord:
		// Respuesta en eco de la petición.
		p, _ = decodeRequest(fc, d, o)

	case FuncReadExceptionStatus:
		if !p.need(d, 1, true) {
			break
		}
		p.row("Output Data", fmt.Sprintf("0x%02X (%08b)", d[0], d[0]))
		p.summary = fmt.Sprintf("status=0x%02X", d[0])

	case FuncGetCommEventCounter:
		if !p.need(d, 4, true) {
			break
		}
		st, cnt := be16(d), be16(d[2:])
		p.row("Status", commStatus(st))
		p.row("Event Count", u16Str(cnt))
		p.summary = fmt.Sprintf("events=%d %s", cnt, commStatus(st))

	case FuncGetCommEventLog:
		if !p.need(d, 7, false) {
			break
		}
		bc, st, evc, msgc, events := d[0], be16(d[1:]), be16(d[3:]), be16(d[5:]), d[7:]
		p.row("Byte Count", u8Str(bc))
		if int(bc) != len(d)-1 {
			p.warn("byte count %d but %d bytes present", bc, len(d)-1)
		}
		p.row("Status", commStatus(st))
		p.row("Event Count", u16Str(evc))
		p.row("Message Count", u16Str(msgc))
		for i, e := range events {
			p.item(fmt.Sprintf("Event %-2d 0x%02X %s", i, e, commEventText(e)))
		}
		p.summary = fmt.Sprintf("%d events", len(events))

	case FuncWriteMultipleCoils, FuncWriteMultipleRegs:
		if !p.need(d, 4, true) {
			break
		}
		addr, n := be16(d), be16(d[2:])
		p.row("Start Address", addrStr(addr))
		p.row("Quantity", u16Str(n))
		if known && (addr != start || n != qty) {
			p.warn("response (addr=%d qty=%d) does not echo request (addr=%d qty=%d)", addr, n, start, qty)
		}
		p.summary = fmt.Sprintf("addr=%d qty=%d written", addr, n)

	case FuncReportServerID:
		if !p.need(d, 1, false) {
			break
		}
		bc, data := d[0], d[1:]
		p.row("Byte Count", u8Str(bc))
		if len(data) != int(bc) {
			p.warn("byte count %d but %d bytes present", bc, len(data))
		}
		if len(data) > 0 {
			run := data[len(data)-1]
			id := data[:len(data)-1]
			p.row("Server ID", fmt.Sprintf("%s  %q", textout.Flat(id), printable(id)))
			rs := fmt.Sprintf("0x%02X", run)
			switch run {
			case 0x00:
				rs += " (OFF)"
			case 0xFF:
				rs += " (ON)"
			}
			p.row("Run Indicator", rs)
			p.summary = fmt.Sprintf("id=%q", printable(id))
		}

	case FuncReadFileRecord:
		if !p.need(d, 1, false) {
			break
		}
		rdl, subs := d[0], d[1:]
		p.row("Response Data Length", u8Str(rdl))
		if len(subs) != int(rdl) {
			p.warn("data length %d but %d bytes present", rdl, len(subs))
		}
		n := 0
		for i := 0; i < len(subs); {
			flen := int(subs[i])
			if flen < 1 || i+1+flen > len(subs) {
				p.warn("sub-response %d truncated", n+1)
				break
			}
			n++
			ref, data := subs[i+1], subs[i+2:i+1+flen]
			p.item(fmt.Sprintf("Sub-response %d: ref=%d, %d registers", n, ref, len(data)/2))
			for _, r := range o.regRows(data, 0, false) {
				p.item("  " + r.Value)
			}
			i += 1 + flen
		}
		p.summary = fmt.Sprintf("%d sub-responses", n)

	case FuncReadFIFOQueue:
		if !p.need(d, 4, false) {
			break
		}
		bc, cnt, vals := be16(d), be16(d[2:]), d[4:]
		p.row("Byte Count", u16Str(bc))
		p.row("FIFO Count", u16Str(cnt))
		if int(bc) != len(d)-2 {
			p.warn("byte count %d but %d bytes present", bc, len(d)-2)
		}
		if cnt > 31 {
			p.warn("FIFO count %d exceeds 31", cnt)
		}
		if len(vals) != 2*int(cnt) {
			p.warn("FIFO count %d but %d value bytes present", cnt, len(vals))
		}
		p.data = o.regRows(vals, 0, false)
		p.summary = fmt.Sprintf("%d values", cnt)

	case FuncEncapsulatedInterface:
		if !p.need(d, 1, false) {
			break
		}
		if d[0] != 0x0E {
			meiRaw(&p, d)
			break
		}
		p.row("MEI Type", "14 (0x0E) Read Device Identification")
		if !p.need(d, 6, false) {
			break
		}
		code, conf, more, next, nobj := d[1], d[2], d[3], d[4], d[5]
		p.row("Read Device ID Code", fmt.Sprintf("%d (%s)", code, orUnknown(devIDCodes[code])))
		p.row("Conformity Level", fmt.Sprintf("0x%02X (%s)", conf, orUnknown(conformityLevels[conf])))
		mf := "no"
		if more == 0xFF {
			mf = "yes"
		}
		p.row("More Follows", mf)
		p.row("Next Object ID", u8Str(next))
		p.row("Number of Objects", u8Str(nobj))
		objs := d[6:]
		got := 0
		for i := 0; i < len(objs); {
			if i+2 > len(objs) || i+2+int(objs[i+1]) > len(objs) {
				p.warn("device identification object %d truncated", got+1)
				break
			}
			id, l := objs[i], int(objs[i+1])
			p.item(fmt.Sprintf("%-20s %q", devIDObjectName(id), printable(objs[i+2:i+2+l])))
			got++
			i += 2 + l
		}
		if got != int(nobj) {
			p.warn("declared %d objects, decoded %d", nobj, got)
		}
		p.summary = fmt.Sprintf("device identification, %d objects", got)

	default:
		if len(d) > 0 {
			p.row("Data", textout.Flat(d))
		}
	}
	return p
}

// ---------------------------------------------------------------------------
// Auxiliares

func diagRows(p *pdu, d []byte) {
	sub := be16(d)
	p.row("Sub-function", fmt.Sprintf("%d (0x%04X) %s", sub, sub, diagSubName(sub)))
	data := d[2:]
	if len(data) > 0 {
		p.row("Data", textout.Flat(data))
	}
	if len(data) == 2 && sub >= 0x0A && sub <= 0x12 {
		p.row("Counter", u16Str(be16(data)))
	}
	p.summary = diagSubName(sub)
}

func maskRows(p *pdu, d []byte) {
	addr, and, or := be16(d), be16(d[2:]), be16(d[4:])
	p.row("Reference Address", addrStr(addr))
	p.row("AND Mask", fmt.Sprintf("0x%04X (%016b)", and, and))
	p.row("OR Mask", fmt.Sprintf("0x%04X (%016b)", or, or))
	p.item(fmt.Sprintf("[%d] = (current AND 0x%04X) OR (0x%04X AND 0x%04X)", addr, and, or, ^and))
	p.summary = fmt.Sprintf("addr=%d and=0x%04X or=0x%04X", addr, and, or)
}

func fileRecords(p *pdu, d []byte, o *Options) {
	rdl, subs := d[0], d[1:]
	p.row("Request Data Length", u8Str(rdl))
	if len(subs) != int(rdl) {
		p.warn("data length %d but %d bytes present", rdl, len(subs))
	}
	n := 0
	for i := 0; i < len(subs); {
		if i+7 > len(subs) {
			p.warn("sub-request %d truncated", n+1)
			break
		}
		ref, file, rec, length := subs[i], be16(subs[i+1:]), be16(subs[i+3:]), int(be16(subs[i+5:]))
		end := i + 7 + 2*length
		if end > len(subs) {
			p.warn("sub-request %d: record data truncated", n+1)
			break
		}
		n++
		p.item(fmt.Sprintf("Sub-request %d: ref=%d file=%d record=%d length=%d", n, ref, file, rec, length))
		for _, r := range o.regRows(subs[i+7:end], 0, false) {
			p.item("  " + r.Value)
		}
		i = end
	}
	p.summary = fmt.Sprintf("%d sub-requests", n)
}

func meiRaw(p *pdu, d []byte) {
	name := "unknown"
	if d[0] == 0x0D {
		name = "CANopen General Reference"
	}
	p.row("MEI Type", fmt.Sprintf("%d (0x%02X) %s", d[0], d[0], name))
	if len(d) > 1 {
		p.row("Data", textout.Flat(d[1:]))
	}
	p.summary = "MEI " + name
}

func commStatus(st uint16) string {
	switch st {
	case 0xFFFF:
		return "busy (0xFFFF)"
	case 0x0000:
		return "ready (0x0000)"
	}
	return fmt.Sprintf("0x%04X", st)
}

func commEventText(b byte) string {
	switch {
	case b == 0x00:
		return "communication restart"
	case b == 0x04:
		return "entered listen only mode"
	case b&0x80 != 0:
		return "receive event" + bitNames(b, map[int]string{1: "comm error", 4: "char overrun", 5: "listen only", 6: "broadcast"})
	case b&0xC0 == 0x40:
		return "send event" + bitNames(b, map[int]string{0: "read exception", 1: "abort exception", 2: "busy exception",
			3: "NAK exception", 4: "write timeout", 5: "listen only"})
	}
	return "reserved"
}

func bitNames(b byte, names map[int]string) string {
	var out []string
	for i := 0; i < 8; i++ {
		if n, ok := names[i]; ok && b&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return " (" + strings.Join(out, ", ") + ")"
}

func printable(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7F {
			s.WriteByte(c)
		} else {
			s.WriteByte('.')
		}
	}
	return s.String()
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// ---------------------------------------------------------------------------
// Formato de valores

func label(i int, start uint16, known bool) string {
	if known {
		return fmt.Sprintf("[%d]", int(start)+i)
	}
	return fmt.Sprintf("[+%d]", i)
}

// regRows formatea registros de 16 bits y, opcionalmente, sus interpretaciones de 32 bits.
func (o *Options) regRows(b []byte, start uint16, known bool) []textout.Row {
	n := len(b) / 2
	limit := n
	if o.MaxItems > 0 && limit > o.MaxItems {
		limit = o.MaxItems
	}
	rows := make([]textout.Row, 0, limit+limit/2+1)
	for i := 0; i < limit; i++ {
		v := be16(b[2*i:])
		rows = append(rows, textout.Row{Value: fmt.Sprintf("%-8s 0x%04X  u16=%-5d  i16=%d", label(i, start, known), v, v, int16(v))})
	}
	if o.Float32 != "" || o.Int32 != "" {
		for i := 0; i+1 < limit; i += 2 {
			w := b[2*i : 2*i+4]
			lbl := label(i, start, known)
			if known {
				lbl = fmt.Sprintf("[%d-%d]", int(start)+i, int(start)+i+1)
			} else {
				lbl = fmt.Sprintf("[+%d-%d]", i, i+1)
			}
			var parts []string
			if o.Float32 != "" {
				f := math.Float32frombits(order32(w, o.Float32))
				parts = append(parts, fmt.Sprintf("f32(%s)=%s", strings.ToUpper(o.Float32), strconv.FormatFloat(float64(f), 'g', -1, 32)))
			}
			if o.Int32 != "" {
				u := order32(w, o.Int32)
				parts = append(parts, fmt.Sprintf("i32(%s)=%d  u32=%d", strings.ToUpper(o.Int32), int32(u), u))
			}
			rows = append(rows, textout.Row{Value: fmt.Sprintf("%-13s %s", lbl, strings.Join(parts, "  "))})
		}
	}
	if limit < n {
		rows = append(rows, textout.Row{Value: fmt.Sprintf("... %d more registers (see --max-items)", n-limit)})
	}
	if len(b)%2 != 0 {
		rows = append(rows, textout.Row{Value: fmt.Sprintf("trailing byte 0x%02X", b[len(b)-1])})
	}
	return rows
}

// order32 compone 4 bytes (A B C D en orden de llegada) según el orden pedido.
func order32(w []byte, ord string) uint32 {
	a, b, c, d := uint32(w[0]), uint32(w[1]), uint32(w[2]), uint32(w[3])
	switch ord {
	case "cdab":
		return c<<24 | d<<16 | a<<8 | b
	case "badc":
		return b<<24 | a<<16 | d<<8 | c
	case "dcba":
		return d<<24 | c<<16 | b<<8 | a
	}
	return a<<24 | b<<16 | c<<8 | d
}

// bitRows formatea bits (bobinas/entradas) en grupos de 8; el bit 0 del
// primer byte es la primera dirección.
func (o *Options) bitRows(b []byte, count int, start uint16, known bool) []textout.Row {
	total := count
	if o.MaxItems > 0 && count > o.MaxItems {
		count = o.MaxItems
	}
	var rows []textout.Row
	for i := 0; i < count; i += 8 {
		end := min(i+8, count)
		var bits []string
		for j := i; j < end; j++ {
			bits = append(bits, strconv.Itoa(int(b[j/8]>>(j%8)&1)))
		}
		var lbl string
		if known {
			lbl = fmt.Sprintf("[%d-%d]", int(start)+i, int(start)+end-1)
		} else {
			lbl = fmt.Sprintf("[+%d-%d]", i, end-1)
		}
		rows = append(rows, textout.Row{Value: fmt.Sprintf("%-13s %s", lbl, strings.Join(bits, " "))})
	}
	if count < total {
		rows = append(rows, textout.Row{Value: fmt.Sprintf("... %d more bits (see --max-items)", total-count)})
	}
	return rows
}
