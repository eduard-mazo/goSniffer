package iec104

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Field es un elemento decodificado de un objeto de información.
type Field struct{ Name, Value string }

// InfoObject es un objeto de información (IOA + elementos).
type InfoObject struct {
	IOA    uint32
	Fields []Field
	// Num es el valor principal del objeto (medida, estado, contador o
	// consigna) cuando lo tiene; ValueField es el campo que lo muestra.
	Num        float64
	HasNum     bool
	ValueField string
}

func (o *InfoObject) setNum(field string, v float64) {
	o.Num, o.HasNum, o.ValueField = v, true, field
}

// Get devuelve el valor de un campo por nombre ("" si no existe).
func (o *InfoObject) Get(name string) string {
	for _, f := range o.Fields {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

func (o *InfoObject) add(name, value string) {
	o.Fields = append(o.Fields, Field{name, value})
}

// String devuelve "IOA 1001     Val: 12.5  Q: good ...".
func (o *InfoObject) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "IOA %-8d", o.IOA)
	for i, f := range o.Fields {
		if i > 0 {
			b.WriteString("  ")
		}
		b.WriteString(f.Name)
		b.WriteString(": ")
		b.WriteString(f.Value)
	}
	return strings.TrimRight(b.String(), " ")
}

var errTruncated = errors.New("truncated")

// reader lee de forma segura; el primer error queda registrado.
type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return make([]byte, n)
	}
	if r.off+n > len(r.b) {
		r.err = errTruncated
		return make([]byte, n)
	}
	s := r.b[r.off : r.off+n]
	r.off += n
	return s
}

func (r *reader) u8() byte       { return r.take(1)[0] }
func (r *reader) u16() uint16    { return binary.LittleEndian.Uint16(r.take(2)) }
func (r *reader) u32() uint32    { return binary.LittleEndian.Uint32(r.take(4)) }
func (r *reader) remaining() int { return len(r.b) - r.off }

// ioa lee una dirección de objeto de información de n octetos.
func (r *reader) ioa(n int) uint32 {
	var v uint32
	for i, c := range r.take(n) {
		v |= uint32(c) << (8 * i)
	}
	return v
}

func (r *reader) u24() uint32 {
	b := r.take(3)
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16
}

type elem func(r *reader, o *InfoObject)

func seq(es ...elem) func(r *reader, o *InfoObject) {
	return func(r *reader, o *InfoObject) {
		for _, e := range es {
			e(r, o)
		}
	}
}

// ---------------------------------------------------------------------------
// Calificadores de calidad

const (
	qOV = 0x01 // overflow (QDS)
	qEI = 0x08 // elapsed time invalid (SEP/QDP)
	qBL = 0x10 // blocked
	qSB = 0x20 // substituted
	qNT = 0x40 // not topical
	qIV = 0x80 // invalid
)

func qualityText(b byte, mask byte) string {
	var fl []string
	add := func(bit byte, name string) {
		if mask&bit != 0 && b&bit != 0 {
			fl = append(fl, name)
		}
	}
	add(qIV, "IV")
	add(qNT, "NT")
	add(qSB, "SB")
	add(qBL, "BL")
	add(qEI, "EI")
	add(qOV, "OV")
	if len(fl) == 0 {
		return "good"
	}
	return strings.Join(fl, ",")
}

func siq(r *reader, o *InfoObject) {
	b := r.u8()
	if b&0x01 != 0 {
		o.add("Val", "ON (1)")
	} else {
		o.add("Val", "OFF (0)")
	}
	o.setNum("Val", float64(b&0x01))
	o.add("Q", qualityText(b, qIV|qNT|qSB|qBL))
}

func dpiText(v byte) string {
	switch v & 0x03 {
	case 1:
		return "OFF (1)"
	case 2:
		return "ON (2)"
	case 0:
		return "INTERMEDIATE (0)"
	}
	return "INDETERMINATE (3)"
}

func diq(r *reader, o *InfoObject) {
	b := r.u8()
	o.add("Val", dpiText(b))
	o.setNum("Val", float64(b&0x03))
	o.add("Q", qualityText(b, qIV|qNT|qSB|qBL))
}

func qds(r *reader, o *InfoObject) {
	o.add("Q", qualityText(r.u8(), qIV|qNT|qSB|qBL|qOV))
}

func qdp(r *reader, o *InfoObject) {
	o.add("Q", qualityText(r.u8(), qIV|qNT|qSB|qBL|qEI))
}

// ---------------------------------------------------------------------------
// Valores

func vti(r *reader, o *InfoObject) {
	b := r.u8()
	v := int(b & 0x7F)
	if v >= 64 {
		v -= 128
	}
	s := strconv.Itoa(v)
	if b&0x80 != 0 {
		s += " (transient)"
	}
	o.add("Val", s)
	o.setNum("Val", float64(v))
}

func bsi(r *reader, o *InfoObject) {
	v := r.u32()
	o.add("Val", fmt.Sprintf("0x%08X", v))
	o.setNum("Val", float64(v))
}

func nva(r *reader, o *InfoObject) {
	raw := int16(r.u16())
	o.add("Val", fmt.Sprintf("%s (raw %d)", strconv.FormatFloat(float64(raw)/32768.0, 'f', 6, 64), raw))
	o.setNum("Val", float64(raw)/32768.0)
}

func sva(r *reader, o *InfoObject) {
	v := int16(r.u16())
	o.add("Val", strconv.Itoa(int(v)))
	o.setNum("Val", float64(v))
}

func r32(r *reader, o *InfoObject) {
	f := math.Float32frombits(r.u32())
	o.add("Val", strconv.FormatFloat(float64(f), 'g', -1, 32))
	o.setNum("Val", float64(f))
}

func bcr(r *reader, o *InfoObject) {
	v := int32(r.u32())
	b := r.u8()
	o.add("Val", strconv.Itoa(int(v)))
	o.setNum("Val", float64(v))
	o.add("SeqN", strconv.Itoa(int(b&0x1F)))
	var fl []string
	if b&0x80 != 0 {
		fl = append(fl, "IV")
	}
	if b&0x40 != 0 {
		fl = append(fl, "CA")
	}
	if b&0x20 != 0 {
		fl = append(fl, "CY")
	}
	if len(fl) == 0 {
		o.add("Q", "good")
	} else {
		o.add("Q", strings.Join(fl, ","))
	}
}

func sep(r *reader, o *InfoObject) {
	b := r.u8()
	o.add("Val", dpiText(b))
	o.setNum("Val", float64(b&0x03))
	o.add("Q", qualityText(b, qIV|qNT|qSB|qBL|qEI))
}

func spe(r *reader, o *InfoObject) {
	b := r.u8()
	o.add("Start", flagList(b, []string{"GS", "SL1", "SL2", "SL3", "SIE", "SRD"}))
}

func oci(r *reader, o *InfoObject) {
	b := r.u8()
	o.add("Trip", flagList(b, []string{"GC", "CL1", "CL2", "CL3"}))
}

func flagList(b byte, names []string) string {
	var fl []string
	for i, n := range names {
		if b&(1<<i) != 0 {
			fl = append(fl, n)
		}
	}
	if len(fl) == 0 {
		return fmt.Sprintf("none (0x%02X)", b)
	}
	return fmt.Sprintf("%s (0x%02X)", strings.Join(fl, ","), b)
}

func scd(r *reader, o *InfoObject) {
	st := r.u16()
	cd := r.u16()
	o.add("Val", fmt.Sprintf("ST=%016b CD=%016b", st, cd))
}

// ---------------------------------------------------------------------------
// Comandos

var quNames = map[byte]string{
	0: "no additional definition",
	1: "short pulse",
	2: "long pulse",
	3: "persistent output",
}

func quText(qu byte) string {
	if s, ok := quNames[qu]; ok {
		return fmt.Sprintf("%d (%s)", qu, s)
	}
	return fmt.Sprintf("%d (reserved)", qu)
}

func seText(b byte) string {
	if b&0x80 != 0 {
		return "select"
	}
	return "execute"
}

func sco(r *reader, o *InfoObject) {
	b := r.u8()
	if b&0x01 != 0 {
		o.add("SCS", "ON (1)")
	} else {
		o.add("SCS", "OFF (0)")
	}
	o.setNum("SCS", float64(b&0x01))
	o.add("QU", quText((b>>2)&0x1F))
	o.add("S/E", seText(b))
}

func dco(r *reader, o *InfoObject) {
	b := r.u8()
	var s string
	switch b & 0x03 {
	case 1:
		s = "OFF (1)"
	case 2:
		s = "ON (2)"
	default:
		s = fmt.Sprintf("not permitted (%d)", b&0x03)
	}
	o.add("DCS", s)
	o.setNum("DCS", float64(b&0x03))
	o.add("QU", quText((b>>2)&0x1F))
	o.add("S/E", seText(b))
}

func rco(r *reader, o *InfoObject) {
	b := r.u8()
	var s string
	switch b & 0x03 {
	case 1:
		s = "next step LOWER (1)"
	case 2:
		s = "next step HIGHER (2)"
	default:
		s = fmt.Sprintf("not permitted (%d)", b&0x03)
	}
	o.add("RCS", s)
	o.setNum("RCS", float64(b&0x03))
	o.add("QU", quText((b>>2)&0x1F))
	o.add("S/E", seText(b))
}

func qos(r *reader, o *InfoObject) {
	b := r.u8()
	o.add("QL", strconv.Itoa(int(b&0x7F)))
	o.add("S/E", seText(b))
}

// ---------------------------------------------------------------------------
// Sistema

func coi(r *reader, o *InfoObject) {
	b := r.u8()
	var cause string
	switch c := b & 0x7F; {
	case c == 0:
		cause = "local power switch on"
	case c == 1:
		cause = "local manual reset"
	case c == 2:
		cause = "remote reset"
	case c < 32:
		cause = fmt.Sprintf("reserved (%d)", c)
	default:
		cause = fmt.Sprintf("private (%d)", c)
	}
	o.add("COI", cause)
	if b&0x80 != 0 {
		o.add("Params", "changed local parameters")
	} else {
		o.add("Params", "unchanged")
	}
}

func qoi(r *reader, o *InfoObject) {
	b := r.u8()
	var s string
	switch {
	case b == 20:
		s = "station interrogation (global)"
	case b >= 21 && b <= 36:
		s = fmt.Sprintf("interrogation of group %d", b-20)
	case b == 0:
		s = "not used"
	default:
		s = "reserved"
	}
	o.add("QOI", fmt.Sprintf("%d (%s)", b, s))
}

func qcc(r *reader, o *InfoObject) {
	b := r.u8()
	rqt := b & 0x3F
	var rs string
	switch {
	case rqt == 0:
		rs = "no counter requested"
	case rqt >= 1 && rqt <= 4:
		rs = fmt.Sprintf("group %d counter", rqt)
	case rqt == 5:
		rs = "general counter request"
	default:
		rs = "reserved"
	}
	frz := []string{"read (no freeze or reset)", "counter freeze without reset", "counter freeze with reset", "counter reset"}[b>>6]
	o.add("RQT", fmt.Sprintf("%d (%s)", rqt, rs))
	o.add("FRZ", fmt.Sprintf("%d (%s)", b>>6, frz))
}

func fbp(r *reader, o *InfoObject) {
	v := r.u16()
	s := fmt.Sprintf("0x%04X", v)
	if v != 0x55AA {
		s += " (expected 0x55AA)"
	}
	o.add("FBP", s)
}

func qrp(r *reader, o *InfoObject) {
	b := r.u8()
	s := map[byte]string{0: "not used", 1: "general reset of process", 2: "reset of pending information with time tag of the event buffer"}[b]
	if s == "" {
		s = "reserved"
	}
	o.add("QRP", fmt.Sprintf("%d (%s)", b, s))
}

func tsc(r *reader, o *InfoObject) {
	o.add("TSC", strconv.Itoa(int(r.u16())))
}

// ---------------------------------------------------------------------------
// Parámetros

func qpm(r *reader, o *InfoObject) {
	b := r.u8()
	kpa := b & 0x3F
	s := map[byte]string{1: "threshold value", 2: "smoothing factor", 3: "low limit", 4: "high limit"}[kpa]
	if s == "" {
		s = "reserved"
	}
	o.add("KPA", fmt.Sprintf("%d (%s)", kpa, s))
	if b&0x40 != 0 {
		o.add("LPC", "changed")
	}
	if b&0x80 != 0 {
		o.add("POP", "not in operation")
	}
}

func qpa(r *reader, o *InfoObject) {
	b := r.u8()
	s := map[byte]string{
		1: "act/deact of previously loaded parameters",
		2: "act/deact of parameter of addressed object",
		3: "act/deact of persistent cyclic/periodic transmission",
	}[b]
	if s == "" {
		s = "reserved"
	}
	o.add("QPA", fmt.Sprintf("%d (%s)", b, s))
}

// ---------------------------------------------------------------------------
// Ficheros

func nof(r *reader, o *InfoObject) { o.add("File", strconv.Itoa(int(r.u16()))) }
func nos(r *reader, o *InfoObject) { o.add("Section", strconv.Itoa(int(r.u8()))) }
func lof(r *reader, o *InfoObject) { o.add("Length", strconv.Itoa(int(r.u24()))) }
func chs(r *reader, o *InfoObject) { o.add("Checksum", fmt.Sprintf("0x%02X", r.u8())) }

func frq(r *reader, o *InfoObject) {
	b := r.u8()
	if b&0x80 != 0 {
		o.add("FRQ", "negative confirm (file not ready)")
	} else {
		o.add("FRQ", "positive confirm (file ready)")
	}
}

func srq(r *reader, o *InfoObject) {
	if r.u8()&0x80 != 0 {
		o.add("SRQ", "section not ready")
	} else {
		o.add("SRQ", "section ready")
	}
}

var fileErr = map[byte]string{
	0: "", 1: "requested memory space not available", 2: "checksum failed",
	3: "unexpected communication service", 4: "unexpected name of file", 5: "unexpected name of section",
}

func fileErrText(b byte) string {
	e := b >> 4
	if s, ok := fileErr[e]; ok {
		return s
	}
	return fmt.Sprintf("reserved error %d", e)
}

func scq(r *reader, o *InfoObject) {
	b := r.u8()
	s := map[byte]string{0: "default", 1: "select file", 2: "request file", 3: "deactivate file", 4: "delete file",
		5: "select section", 6: "request section", 7: "deactivate section"}[b&0x0F]
	if s == "" {
		s = "reserved"
	}
	o.add("SCQ", s)
	if e := fileErrText(b); e != "" {
		o.add("Error", e)
	}
}

func lsq(r *reader, o *InfoObject) {
	b := r.u8()
	s := map[byte]string{1: "file transfer without deactivation", 2: "file transfer with deactivation",
		3: "section transfer without deactivation", 4: "section transfer with deactivation"}[b]
	if s == "" {
		s = "reserved"
	}
	o.add("LSQ", fmt.Sprintf("%d (%s)", b, s))
}

func afq(r *reader, o *InfoObject) {
	b := r.u8()
	s := map[byte]string{1: "positive ack of file transfer", 2: "negative ack of file transfer",
		3: "positive ack of section transfer", 4: "negative ack of section transfer"}[b&0x0F]
	if s == "" {
		s = "reserved"
	}
	o.add("AFQ", s)
	if e := fileErrText(b); e != "" {
		o.add("Error", e)
	}
}

func sof(r *reader, o *InfoObject) {
	b := r.u8()
	var fl []string
	if b&0x20 != 0 {
		fl = append(fl, "LFD")
	}
	if b&0x40 != 0 {
		fl = append(fl, "FOR(subdirectory)")
	}
	if b&0x80 != 0 {
		fl = append(fl, "FA(transfer active)")
	}
	s := fmt.Sprintf("status=%d", b&0x1F)
	if len(fl) > 0 {
		s += " " + strings.Join(fl, ",")
	}
	o.add("SOF", s)
}

func segment(r *reader, o *InfoObject) {
	n := int(r.u8())
	data := r.take(n)
	if r.err != nil {
		return
	}
	s := fmt.Sprintf("%d bytes", n)
	if n > 0 {
		show := data
		if len(show) > 16 {
			show = show[:16]
		}
		s += ": " + strings.ToUpper(fmt.Sprintf("% x", show))
		if n > 16 {
			s += " ..."
		}
	}
	o.add("Segment", s)
}

// ---------------------------------------------------------------------------
// Etiquetas de tiempo

var weekdays = []string{"", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}

// FormatCP56 decodifica CP56Time2a sin normalizar valores fuera de rango
// (se muestran tal cual y se marcan).
func FormatCP56(b []byte) string {
	if len(b) < 7 {
		return "truncated"
	}
	ms := int(binary.LittleEndian.Uint16(b[0:2]))
	minute := int(b[2] & 0x3F)
	hour := int(b[3] & 0x1F)
	day := int(b[4] & 0x1F)
	dow := int(b[4] >> 5)
	month := int(b[5] & 0x0F)
	year := 2000 + int(b[6]&0x7F)
	s := fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d.%03d", year, month, day, hour, minute, ms/1000, ms%1000)
	if dow != 0 {
		s += " " + weekdays[dow]
	}
	if b[3]&0x80 != 0 {
		s += " SU"
	}
	if b[2]&0x80 != 0 {
		s += " IV"
	}
	if ms > 59999 || minute > 59 || hour > 23 || day == 0 || month == 0 || month > 12 {
		s += " (out of range)"
	}
	return s
}

func cp56(name string) elem {
	return func(r *reader, o *InfoObject) {
		b := r.take(7)
		o.add(name, FormatCP56(b))
	}
}

func cp24(r *reader, o *InfoObject) {
	b := r.take(3)
	ms := int(binary.LittleEndian.Uint16(b[0:2]))
	s := fmt.Sprintf("xx:%02d:%02d.%03d", b[2]&0x3F, ms/1000, ms%1000)
	if b[2]&0x80 != 0 {
		s += " IV"
	}
	o.add("Time", s)
}

func cp16(name string) elem {
	return func(r *reader, o *InfoObject) {
		o.add(name, fmt.Sprintf("%d ms", r.u16()))
	}
}
