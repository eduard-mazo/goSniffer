package iec104

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/filter"
	"iec104sniffer/internal/process"
	"iec104sniffer/internal/textout"
)

// DefaultPort es el puerto TCP estándar de IEC 60870-5-104.
const DefaultPort = 2404

// TypeFilter selecciona qué tramas se muestran.
type TypeFilter struct {
	all  bool
	cats map[string]bool
	ids  map[byte]bool
}

// ParseTypeFilter acepta una lista separada por comas de categorías
// (analog, digital, ..., link), nombres de tipo (M_ME_NC_1) o IDs numéricos.
// Una cadena vacía o "all" muestra todo.
func ParseTypeFilter(s string) (TypeFilter, error) {
	f := TypeFilter{cats: map[string]bool{}, ids: map[byte]bool{}}
	if strings.TrimSpace(s) == "" {
		f.all = true
		return f, nil
	}
	byName := map[string]byte{}
	for id, d := range typeDefs {
		byName[strings.ToLower(d.Name)] = id
	}
	validCat := map[string]bool{}
	for _, c := range Categories {
		validCat[c] = true
	}
	for tok := range strings.SplitSeq(s, ",") {
		tok = strings.ToLower(strings.TrimSpace(tok))
		switch {
		case tok == "":
		case tok == "all":
			f.all = true
		case validCat[tok]:
			f.cats[tok] = true
		case byName[tok] != 0:
			f.ids[byName[tok]] = true
		default:
			n, err := strconv.Atoi(tok)
			if err != nil || n < 1 || n > 255 {
				return f, fmt.Errorf("filtro desconocido %q (categorías: %s; o nombre de tipo como M_ME_NC_1; o ID numérico)",
					tok, strings.Join(Categories, ", "))
			}
			f.ids[byte(n)] = true
		}
	}
	return f, nil
}

// Active indica si se está filtrando por tipo.
func (f TypeFilter) Active() bool { return !f.all }

// MatchType comprueba un identificador de tipo ASDU.
func (f TypeFilter) MatchType(id byte) bool {
	if f.all || f.ids[id] {
		return true
	}
	if d, ok := typeDefs[id]; ok {
		return f.cats[d.Cat]
	}
	return false
}

// MatchLink comprueba las tramas S y U.
func (f TypeFilter) MatchLink() bool { return f.all || f.cats[CatLink] }

// Options configura el decodificador.
type Options struct {
	Types  TypeFilter
	Points filter.Ranges // IOA
	CAs    filter.Ranges // dirección común de ASDU
	K      int           // máximo de tramas I sin confirmar (0 = no comprobar)
	Params Params        // tamaños de campo (cero = estándar 104)
	// Store recibe todos los valores de proceso (sin aplicar los filtros de
	// visualización) y aporta los nombres del mapa de señales. nil = no se usa.
	Store   *process.Store
	Compact bool
	Raw     bool
	Out     io.Writer
}

type halfState struct {
	ns, nr  int // último N(S) enviado y último N(R) enviado; -1 = desconocido
	kWarned bool
}

type session struct {
	client, server halfState
}

// Decoder implementa capture.Protocol para IEC 104.
type Decoder struct {
	opt      Options
	sessions map[capture.ConnKey]*session
	st       stats
}

type stats struct {
	apdus, iFrames, sFrames, uFrames uint64
	malformed, seqWarnings, negative uint64
	shown                            uint64
	types                            map[byte]uint64
	ufuncs                           map[UFunc]uint64
	causes                           map[byte]uint64
}

// NewDecoder crea un decodificador IEC 104.
func NewDecoder(o Options) *Decoder {
	if o.Out == nil {
		o.Out = os.Stdout
	}
	if o.Params == (Params{}) {
		o.Params = Standard
	}
	if !o.Types.all && o.Types.cats == nil {
		o.Types.all = true // valor cero: sin filtro
	}
	return &Decoder{
		opt:      o,
		sessions: make(map[capture.ConnKey]*session),
		st: stats{
			types:  map[byte]uint64{},
			ufuncs: map[UFunc]uint64{},
			causes: map[byte]uint64{},
		},
	}
}

// Name implementa capture.Protocol.
func (d *Decoder) Name() string { return "IEC104" }

// Frame implementa capture.Protocol.
func (d *Decoder) Frame(buf []byte) (int, int) { return d.opt.Params.Frame(buf) }

// ResetConn implementa capture.Protocol. En una conexión nueva ambos extremos
// empiezan con N(S)=0 y N(R)=0, lo que permite validar desde la primera trama.
func (d *Decoder) ResetConn(c capture.ConnKey, opened bool) {
	if !opened {
		delete(d.sessions, c)
		return
	}
	fresh := halfState{ns: 0x7FFF, nr: 0} // "último N(S)" = 32767 → se espera 0
	d.sessions[c] = &session{client: fresh, server: fresh}
}

// Tick implementa capture.Protocol.
func (d *Decoder) Tick(time.Time) {}

// HandleFrame implementa capture.Protocol.
func (d *Decoder) HandleFrame(m *capture.Meta, frame []byte) {
	a, err := d.opt.Params.ParseAPDU(frame)
	if err != nil {
		d.st.malformed++
		textout.Event(d.opt.Out, m.Time, m.Num, d.Name(), m.Src.String(), m.Dst.String(), "⚠ "+err.Error())
		return
	}
	d.count(a)
	if a.Format == FormatI && a.ASDU.Err == nil {
		vals := d.values(m, a.ASDU)
		d.opt.Store.Annotate(vals)
		d.opt.Store.Record(vals)
	}
	warns := d.track(m, a)
	d.st.seqWarnings += uint64(len(warns))

	objs, show := d.visible(a)
	if !show {
		// Los avisos de secuencia se muestran aunque la trama esté filtrada.
		for _, w := range warns {
			textout.Event(d.opt.Out, m.Time, m.Num, d.Name(), m.Src.String(), m.Dst.String(), "⚠ "+w)
		}
		return
	}
	d.st.shown++
	rep := d.report(m, a, objs)
	rep.Warnings = append(warns, rep.Warnings...)
	rep.Write(d.opt.Out, d.opt.Compact, d.opt.Raw)
}

func (d *Decoder) count(a *APDU) {
	d.st.apdus++
	switch a.Format {
	case FormatI:
		d.st.iFrames++
		d.st.types[a.ASDU.TypeID]++
		d.st.causes[a.ASDU.Cause]++
		if a.ASDU.Negative {
			d.st.negative++
		}
		if a.ASDU.Err != nil {
			d.st.malformed++
		}
	case FormatS:
		d.st.sFrames++
	case FormatU:
		d.st.uFrames++
		d.st.ufuncs[a.U]++
	}
}

// visible aplica los filtros y devuelve los objetos a mostrar.
func (d *Decoder) visible(a *APDU) ([]InfoObject, bool) {
	o := &d.opt
	if a.Format != FormatI {
		// Con filtros de punto o CA las tramas de enlace solo se muestran si se piden.
		if o.Types.cats[CatLink] {
			return nil, true
		}
		return nil, o.Types.all && !o.Points.Active() && !o.CAs.Active()
	}
	asdu := a.ASDU
	if !o.Types.MatchType(asdu.TypeID) {
		return nil, false
	}
	if !o.CAs.Contains(uint64(asdu.CommonAddr)) {
		return nil, false
	}
	if !o.Points.Active() {
		return asdu.Objects, true
	}
	var out []InfoObject
	for _, obj := range asdu.Objects {
		if o.Points.Contains(uint64(obj.IOA)) {
			out = append(out, obj)
		}
	}
	return out, len(out) > 0
}

// track comprueba la continuidad de N(S)/N(R) y la ventana k por conexión.
func (d *Decoder) track(m *capture.Meta, a *APDU) []string {
	s := d.sessions[m.Conn]
	if s == nil {
		// Captura iniciada a mitad de conexión: estado desconocido.
		s = &session{client: halfState{-1, -1, false}, server: halfState{-1, -1, false}}
		d.sessions[m.Conn] = s
	}
	me, peer := &s.client, &s.server
	if m.FromServer() {
		me, peer = &s.server, &s.client
	}
	var warns []string
	switch a.Format {
	case FormatI:
		ns := int(a.SendSeq)
		if me.ns >= 0 {
			exp := (me.ns + 1) & 0x7FFF
			switch {
			case ns == me.ns:
				warns = append(warns, fmt.Sprintf("duplicate N(S)=%d", ns))
			case ns != exp:
				missing := (ns - exp) & 0x7FFF
				if missing < 0x4000 {
					warns = append(warns, fmt.Sprintf("N(S) sequence gap: expected %d, got %d (%d I-frames missing)", exp, ns, missing))
				} else {
					warns = append(warns, fmt.Sprintf("N(S) went backwards: expected %d, got %d", exp, ns))
				}
			}
		}
		me.ns = ns
		warns = append(warns, checkNR(me, peer, int(a.RecvSeq))...)
		if d.opt.K > 0 && peer.nr >= 0 {
			unacked := (me.ns + 1 - peer.nr) & 0x7FFF
			if unacked > d.opt.K && unacked < 0x4000 {
				if !me.kWarned {
					warns = append(warns, fmt.Sprintf("%d unacknowledged I-frames exceeds k=%d", unacked, d.opt.K))
					me.kWarned = true
				}
			} else {
				me.kWarned = false
			}
		}
	case FormatS:
		warns = append(warns, checkNR(me, peer, int(a.RecvSeq))...)
	case FormatU:
		if a.U == UStartDTAct || a.U == UStartDTCon {
			// Tras STARTDT el estado de la ventana se considera nuevo.
			me.kWarned = false
		}
	}
	return warns
}

func checkNR(me, peer *halfState, nr int) []string {
	var warns []string
	if peer.ns >= 0 {
		maxAck := (peer.ns + 1) & 0x7FFF
		ahead := (nr - maxAck) & 0x7FFF
		if ahead != 0 && ahead < 0x4000 {
			warns = append(warns, fmt.Sprintf("N(R)=%d acknowledges I-frames not seen (peer last N(S)=%d)", nr, peer.ns))
		}
	}
	if me.nr >= 0 {
		if back := (me.nr - nr) & 0x7FFF; back != 0 && back < 0x4000 {
			warns = append(warns, fmt.Sprintf("N(R) went backwards: %d after %d", nr, me.nr))
		}
	}
	me.nr = nr
	return warns
}

func (d *Decoder) report(m *capture.Meta, a *APDU, objs []InfoObject) *textout.Report {
	r := &textout.Report{
		Num:   m.Num,
		Time:  m.Time,
		Proto: d.Name(),
		Src:   m.Src.String(),
		Dst:   m.Dst.String(),
		Dir:   m.DirLabel(),
		Raw:   a.Raw,
	}
	apci := textout.Section{Title: "APCI", Rows: []textout.Row{
		{Key: "Start", Value: "0x68"},
		{Key: "Length", Value: strconv.Itoa(a.Length)},
	}}
	switch a.Format {
	case FormatS:
		r.Summary = fmt.Sprintf("S-frame  N(R)=%d", a.RecvSeq)
		apci.Rows = append(apci.Rows,
			textout.Row{Key: "Format", Value: "S (numbered supervisory function)"},
			textout.Row{Key: "N(R)", Value: strconv.Itoa(int(a.RecvSeq))})
		r.Sections = []textout.Section{apci}
		return r
	case FormatU:
		r.Summary = "U-frame  " + a.U.String()
		apci.Rows = append(apci.Rows,
			textout.Row{Key: "Format", Value: "U (unnumbered control function)"},
			textout.Row{Key: "Function", Value: fmt.Sprintf("%s – %s (0x%02X)", a.U, uDescs[a.U], byte(a.U))})
		r.Sections = []textout.Section{apci}
		return r
	}

	asdu := a.ASDU
	apci.Rows = append(apci.Rows,
		textout.Row{Key: "Format", Value: "I (information transfer)"},
		textout.Row{Key: "N(S)", Value: strconv.Itoa(int(a.SendSeq))},
		textout.Row{Key: "N(R)", Value: strconv.Itoa(int(a.RecvSeq))})

	def, known := typeDefs[asdu.TypeID]
	name, desc := def.Name, def.Desc
	if !known {
		name, desc = "UNKNOWN", "type identification not defined in IEC 60870-5-101/104"
	}
	flags := ""
	if asdu.Negative {
		flags += " NEG"
	}
	if asdu.Test {
		flags += " TEST"
	}
	r.Summary = fmt.Sprintf("I-frame  N(S)=%d N(R)=%d | %s (%d) | %s%s | CA=%d | %d obj",
		a.SendSeq, a.RecvSeq, name, asdu.TypeID, CauseShort(asdu.Cause), flags, asdu.CommonAddr, asdu.Count)

	sq := "0 (one IOA per object)"
	if asdu.SQ {
		sq = "1 (sequence of elements, single IOA)"
	}
	pn := "positive"
	if asdu.Negative {
		pn = "NEGATIVE confirmation"
	}
	test := "no"
	if asdu.Test {
		test = "YES (test frame)"
	}
	asduSec := textout.Section{Title: "ASDU", Rows: []textout.Row{
		{Key: "Type ID", Value: fmt.Sprintf("%d %s – %s", asdu.TypeID, name, desc)},
		{Key: "SQ", Value: sq},
		{Key: "Number of objects", Value: strconv.Itoa(asdu.Count)},
		{Key: "Cause (COT)", Value: fmt.Sprintf("%d %s – %s", asdu.Cause, CauseShort(asdu.Cause), CauseName(asdu.Cause))},
		{Key: "P/N", Value: pn},
		{Key: "Test", Value: test},
		{Key: "Originator address", Value: originator(asdu, d.opt.Params)},
		{Key: "Common address", Value: strconv.Itoa(int(asdu.CommonAddr))},
	}}
	if d.opt.Points.Active() && len(objs) != len(asdu.Objects) {
		asduSec.Rows = append(asduSec.Rows, textout.Row{Key: "Objects shown",
			Value: fmt.Sprintf("%d of %d (point filter)", len(objs), len(asdu.Objects))})
	}
	objSec := textout.Section{Title: "Information Objects", Compact: true}
	dev := m.Conn.Server.Addr().String()
	for i := range objs {
		row := objs[i].String()
		if sig := d.opt.Store.Signal(process.IEC104, dev, uint32(asdu.CommonAddr), "", objs[i].IOA); sig != nil {
			row += "  → " + sig.Describe(objs[i].Num, objs[i].HasNum)
		}
		objSec.Rows = append(objSec.Rows, textout.Row{Value: row})
	}
	if asdu.Err != nil {
		r.Warnings = append(r.Warnings, "malformed ASDU: "+asdu.Err.Error())
		if len(asdu.Undecoded) > 0 {
			objSec.Rows = append(objSec.Rows, textout.Row{Value: "undecoded: " + textout.Flat(asdu.Undecoded)})
		}
	}
	if asdu.Negative {
		r.Warnings = append(r.Warnings, "negative confirmation (P/N=1): request rejected by peer")
	}
	if asdu.Cause >= 44 && asdu.Cause <= 47 {
		r.Warnings = append(r.Warnings, "peer reports "+CauseName(asdu.Cause))
	}
	r.Sections = []textout.Section{apci, asduSec}
	if len(objSec.Rows) > 0 {
		r.Sections = append(r.Sections, objSec)
	}
	return r
}

// Summary implementa capture.Protocol.
func (d *Decoder) Summary(w io.Writer) {
	s := &d.st
	fmt.Fprintln(w, "IEC 60870-5-104 summary")
	fmt.Fprintf(w, "   %-26s%d (I: %d, S: %d, U: %d)\n", "APDUs:", s.apdus, s.iFrames, s.sFrames, s.uFrames)
	fmt.Fprintf(w, "   %-26s%d\n", "Shown after filters:", s.shown)
	fmt.Fprintf(w, "   %-26s%d\n", "Malformed ASDUs:", s.malformed)
	fmt.Fprintf(w, "   %-26s%d\n", "Negative confirmations:", s.negative)
	fmt.Fprintf(w, "   %-26s%d\n", "Sequence warnings:", s.seqWarnings)
	if len(s.types) > 0 {
		fmt.Fprintln(w, "   ASDU types:")
		ids := make([]int, 0, len(s.types))
		for id := range s.types {
			ids = append(ids, int(id))
		}
		sort.Ints(ids)
		for _, id := range ids {
			fmt.Fprintf(w, "      %-12s(%3d) %10d\n", TypeName(byte(id)), id, s.types[byte(id)])
		}
	}
	if len(s.causes) > 0 {
		fmt.Fprintln(w, "   Causes of transmission:")
		cs := make([]int, 0, len(s.causes))
		for c := range s.causes {
			cs = append(cs, int(c))
		}
		sort.Ints(cs)
		for _, c := range cs {
			fmt.Fprintf(w, "      %-12s(%3d) %10d\n", CauseShort(byte(c)), c, s.causes[byte(c)])
		}
	}
	if len(s.ufuncs) > 0 {
		fmt.Fprintln(w, "   U-frames:")
		us := make([]int, 0, len(s.ufuncs))
		for u := range s.ufuncs {
			us = append(us, int(u))
		}
		sort.Ints(us)
		for _, u := range us {
			fmt.Fprintf(w, "      %-17s %10d\n", UFunc(u).String(), s.ufuncs[UFunc(u)])
		}
	}
}

func originator(a *ASDU, p Params) string {
	if p.COTSize < 2 {
		return "n/a (1-octet COT)"
	}
	return strconv.Itoa(int(a.Originator))
}
