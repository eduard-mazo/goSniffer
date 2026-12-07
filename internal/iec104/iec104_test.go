package iec104

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/filter"
)

// iframe construye una APDU I con la ASDU dada.
func iframe(ns, nr uint16, asdu ...byte) []byte {
	b := []byte{0x68, byte(4 + len(asdu)), byte(ns << 1), byte(ns >> 7), byte(nr << 1), byte(nr >> 7)}
	return append(b, asdu...)
}

func sframe(nr uint16) []byte { return []byte{0x68, 4, 0x01, 0x00, byte(nr << 1), byte(nr >> 7)} }
func uframe(u UFunc) []byte   { return []byte{0x68, 4, byte(u), 0, 0, 0} }

func f32le(f float32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, math.Float32bits(f))
	return b
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestFrame(t *testing.T) {
	tests := []struct {
		name      string
		buf       []byte
		wantN     int
		wantSkip  int
		needsMore bool
	}{
		{"S-frame", sframe(5), 6, 0, false},
		{"U-frame", uframe(UTestFRAct), 6, 0, false},
		{"I-frame", iframe(1, 2, 100, 1, 6, 0, 1, 0, 0, 0, 0, 0x14), 16, 0, false},
		{"garbage before start", append([]byte{1, 2, 3}, sframe(1)...), 0, 3, false},
		{"no start byte", []byte{1, 2, 3}, 0, 3, false},
		{"length too small", []byte{0x68, 2, 0, 0}, 0, 1, false},
		{"invalid U function", []byte{0x68, 4, 0x0F, 0, 0, 0}, 0, 1, false},
		{"S-frame with wrong length", []byte{0x68, 5, 0x01, 0, 2, 0, 0}, 0, 1, false},
		{"I-frame shorter than ASDU header", []byte{0x68, 6, 0, 0, 0, 0, 1, 1}, 0, 1, false},
		{"partial header", []byte{0x68, 4, 0x43}, 0, 0, true},
		{"partial body", iframe(1, 2, 100, 1, 6, 0, 1, 0, 0, 0, 0, 0x14)[:10], 0, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n, skip := Frame(tc.buf)
			if n != tc.wantN || skip != tc.wantSkip {
				t.Errorf("Frame() = (%d, %d), want (%d, %d)", n, skip, tc.wantN, tc.wantSkip)
			}
		})
	}
}

func TestParseAPDUFormats(t *testing.T) {
	a, _ := ParseAPDU(iframe(12345, 32767, 100, 1, 6, 0, 1, 0, 0, 0, 0, 20))
	if a.Format != FormatI || a.SendSeq != 12345 || a.RecvSeq != 32767 {
		t.Errorf("I-frame seq = %d/%d", a.SendSeq, a.RecvSeq)
	}
	a, _ = ParseAPDU(sframe(300))
	if a.Format != FormatS || a.RecvSeq != 300 {
		t.Errorf("S-frame = %+v", a)
	}
	for u := range uNames {
		a, _ = ParseAPDU(uframe(u))
		if a.Format != FormatU || a.U != u {
			t.Errorf("U-frame %s parsed as %+v", u, a)
		}
	}
}

// La COT es de 1 octeto (+P/N +T) seguida de la dirección de origen.
func TestCOTAndOriginator(t *testing.T) {
	// C_SC_NA_1, COT=actcon(7) con P/N=1 y T=1, OA=5, CA=0x0102
	a := ParseASDU([]byte{45, 1, 0x80 | 0x40 | 7, 5, 0x02, 0x01, 0x10, 0x27, 0x00, 0x01})
	if a.Cause != 7 || !a.Negative || !a.Test || a.Originator != 5 || a.CommonAddr != 0x0102 {
		t.Fatalf("got cause=%d neg=%v test=%v oa=%d ca=%d", a.Cause, a.Negative, a.Test, a.Originator, a.CommonAddr)
	}
	if a.Objects[0].IOA != 10000 {
		t.Errorf("IOA = %d", a.Objects[0].IOA)
	}
}

func TestCauseNames(t *testing.T) {
	cases := map[byte]string{3: "spont", 20: "inrogen", 21: "inro1", 36: "inro16", 37: "reqcogen", 41: "reqco4", 47: "unknown-IOA"}
	for c, want := range cases {
		if got := CauseShort(c); got != want {
			t.Errorf("CauseShort(%d) = %q, want %q", c, got, want)
		}
	}
	if !strings.Contains(CauseName(25), "group 5") {
		t.Errorf("CauseName(25) = %q", CauseName(25))
	}
}

func TestDecodeElements(t *testing.T) {
	cp56 := []byte{0x3B, 0x04, 0x0F, 0x0A, 0x05 | 6<<5, 12, 26} // 01.083s, 10:15, sábado 5/12/2026
	tests := []struct {
		name  string
		asdu  []byte
		ioa   uint32
		field string
		want  string
	}{
		{"M_SP_NA_1 ON invalid", []byte{1, 1, 3, 0, 1, 0, 1, 0, 0, 0x81}, 1, "Val", "ON (1)"},
		{"M_SP_NA_1 quality", []byte{1, 1, 3, 0, 1, 0, 1, 0, 0, 0xC1}, 1, "Q", "IV,NT"},
		{"M_DP_NA_1 ON", []byte{3, 1, 3, 0, 1, 0, 2, 0, 0, 0x02}, 2, "Val", "ON (2)"},
		{"M_ST_NA_1 negative transient", []byte{5, 1, 3, 0, 1, 0, 3, 0, 0, 0x80 | 0x7E, 0}, 3, "Val", "-2 (transient)"},
		{"M_BO_NA_1", []byte{7, 1, 3, 0, 1, 0, 4, 0, 0, 0x78, 0x56, 0x34, 0x12, 0}, 4, "Val", "0x12345678"},
		{"M_ME_NA_1 normalized", []byte{9, 1, 3, 0, 1, 0, 5, 0, 0, 0x00, 0x40, 0}, 5, "Val", "0.500000 (raw 16384)"},
		{"M_ME_NB_1 scaled", []byte{11, 1, 3, 0, 1, 0, 6, 0, 0, 0x18, 0xFC, 0x01}, 6, "Val", "-1000"},
		{"M_ME_NB_1 overflow", []byte{11, 1, 3, 0, 1, 0, 6, 0, 0, 0x18, 0xFC, 0x01}, 6, "Q", "OV"},
		{"M_ME_NC_1 float", cat([]byte{13, 1, 3, 0, 1, 0, 7, 0, 0}, f32le(12.5), []byte{0}), 7, "Val", "12.5"},
		{"M_IT_NA_1 counter", []byte{15, 1, 37, 0, 1, 0, 8, 0, 0, 0xE8, 0x03, 0, 0, 0x20 | 3}, 8, "Q", "CY"},
		{"M_ME_ND_1", []byte{21, 1, 1, 0, 1, 0, 9, 0, 0, 0x00, 0xC0}, 9, "Val", "-0.500000 (raw -16384)"},
		{"M_SP_TB_1 time", cat([]byte{30, 1, 3, 0, 1, 0, 10, 0, 0, 1}, cp56), 10, "Time", "2026-12-05 10:15:01.083 Sat"},
		{"M_DP_TB_1", cat([]byte{31, 1, 3, 0, 1, 0, 11, 0, 0, 1}, cp56), 11, "Val", "OFF (1)"},
		{"M_ME_TF_1", cat([]byte{36, 1, 3, 0, 1, 0, 12, 0, 0}, f32le(-3.25), []byte{0x80}, cp56), 12, "Q", "IV"},
		{"M_EP_TD_1 elapsed", cat([]byte{38, 1, 3, 0, 1, 0, 13, 0, 0, 2, 0xE8, 0x03}, cp56), 13, "Elapsed", "1000 ms"},
		{"M_EP_TE_1 start events", cat([]byte{39, 1, 3, 0, 1, 0, 14, 0, 0, 0x03, 0, 10, 0}, cp56), 14, "Start", "GS,SL1 (0x03)"},
		{"C_SC_NA_1 select ON", []byte{45, 1, 6, 0, 1, 0, 15, 0, 0, 0x85}, 15, "S/E", "select"},
		{"C_SC_NA_1 QU", []byte{45, 1, 6, 0, 1, 0, 15, 0, 0, 0x85}, 15, "QU", "1 (short pulse)"},
		{"C_DC_NA_1 execute OFF", []byte{46, 1, 6, 0, 1, 0, 16, 0, 0, 0x01}, 16, "DCS", "OFF (1)"},
		{"C_RC_NA_1 higher", []byte{47, 1, 6, 0, 1, 0, 17, 0, 0, 0x02}, 17, "RCS", "next step HIGHER (2)"},
		{"C_SE_NC_1", cat([]byte{50, 1, 6, 0, 1, 0, 18, 0, 0}, f32le(50), []byte{0}), 18, "Val", "50"},
		{"C_SE_NB_1 QL", []byte{49, 1, 6, 0, 1, 0, 19, 0, 0, 100, 0, 0x81}, 19, "S/E", "select"},
		{"C_SC_TA_1", cat([]byte{58, 1, 6, 0, 1, 0, 20, 0, 0, 0x01}, cp56), 20, "Time", "2026-12-05 10:15:01.083 Sat"},
		{"M_EI_NA_1", []byte{70, 1, 4, 0, 1, 0, 0, 0, 0, 0x02}, 0, "COI", "remote reset"},
		{"C_IC_NA_1 global", []byte{100, 1, 6, 0, 1, 0, 0, 0, 0, 20}, 0, "QOI", "20 (station interrogation (global))"},
		{"C_IC_NA_1 group", []byte{100, 1, 6, 0, 1, 0, 0, 0, 0, 23}, 0, "QOI", "23 (interrogation of group 3)"},
		{"C_CI_NA_1", []byte{101, 1, 6, 0, 1, 0, 0, 0, 0, 0x45}, 0, "FRZ", "1 (counter freeze without reset)"},
		{"C_RD_NA_1", []byte{102, 1, 5, 0, 1, 0, 0x39, 0x30, 0}, 12345, "", ""},
		{"C_CS_NA_1", cat([]byte{103, 1, 6, 0, 1, 0, 0, 0, 0}, cp56), 0, "Time", "2026-12-05 10:15:01.083 Sat"},
		{"C_RP_NA_1", []byte{105, 1, 6, 0, 1, 0, 0, 0, 0, 1}, 0, "QRP", "1 (general reset of process)"},
		{"C_TS_TA_1", cat([]byte{107, 1, 6, 0, 1, 0, 0, 0, 0, 0x34, 0x12}, cp56), 0, "TSC", "4660"},
		{"P_ME_NC_1", cat([]byte{112, 1, 6, 0, 1, 0, 30, 0, 0}, f32le(0.5), []byte{0x01}), 30, "KPA", "1 (threshold value)"},
		{"P_AC_NA_1", []byte{113, 1, 6, 0, 1, 0, 0, 0, 0, 3}, 0, "QPA", "3 (act/deact of persistent cyclic/periodic transmission)"},
		{"F_FR_NA_1", []byte{120, 1, 13, 0, 1, 0, 1, 0, 0, 5, 0, 0x00, 0x10, 0, 0x80}, 1, "Length", "4096"},
		{"F_SG_NA_1", []byte{125, 1, 13, 0, 1, 0, 1, 0, 0, 5, 0, 1, 3, 0xAA, 0xBB, 0xCC}, 1, "Segment", "3 bytes: AA BB CC"},
		{"F_DR_TA_1", cat([]byte{126, 1, 5, 0, 1, 0, 1, 0, 0, 5, 0, 0, 1, 0, 0x20}, cp56), 1, "SOF", "status=0 LFD"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := ParseASDU(tc.asdu)
			if a.Err != nil {
				t.Fatalf("unexpected error: %v", a.Err)
			}
			if len(a.Objects) != 1 {
				t.Fatalf("objects = %d", len(a.Objects))
			}
			o := a.Objects[0]
			if o.IOA != tc.ioa {
				t.Errorf("IOA = %d, want %d", o.IOA, tc.ioa)
			}
			if tc.field != "" && o.Get(tc.field) != tc.want {
				t.Errorf("%s = %q, want %q (all: %s)", tc.field, o.Get(tc.field), tc.want, o.String())
			}
		})
	}
}

func TestSequenceOfElements(t *testing.T) {
	// M_SP_NA_1, SQ=1, 3 elementos desde IOA 100
	a := ParseASDU([]byte{1, 0x80 | 3, 20, 0, 1, 0, 100, 0, 0, 1, 0, 1})
	if a.Err != nil || len(a.Objects) != 3 {
		t.Fatalf("err=%v objects=%d", a.Err, len(a.Objects))
	}
	for i, want := range []uint32{100, 101, 102} {
		if a.Objects[i].IOA != want {
			t.Errorf("object %d IOA = %d, want %d", i, a.Objects[i].IOA, want)
		}
	}
	if a.Objects[1].Get("Val") != "OFF (0)" {
		t.Errorf("object 1 = %s", a.Objects[1].String())
	}
}

func TestMalformedASDU(t *testing.T) {
	// Dos objetos declarados, solo hay datos para uno.
	a := ParseASDU(cat([]byte{13, 2, 3, 0, 1, 0, 1, 0, 0}, f32le(1), []byte{0, 2, 0}))
	if a.Err == nil || len(a.Objects) != 1 {
		t.Errorf("truncation not reported: err=%v objects=%d", a.Err, len(a.Objects))
	}
	// Bytes sobrantes
	a = ParseASDU([]byte{1, 1, 3, 0, 1, 0, 1, 0, 0, 1, 0xFF})
	if a.Err == nil || len(a.Undecoded) != 1 {
		t.Errorf("trailing bytes not reported: %v", a.Err)
	}
	// Tipo desconocido
	a = ParseASDU([]byte{99, 1, 3, 0, 1, 0, 1, 0, 0, 1})
	if a.Err == nil || len(a.Undecoded) != 4 {
		t.Errorf("unknown type not reported: %v", a.Err)
	}
}

func TestFormatCP56Flags(t *testing.T) {
	s := FormatCP56([]byte{0, 0, 0x80 | 61, 0x80 | 25, 0, 13, 99})
	for _, want := range []string{"2099-13-00 25:61:00.000", "SU", "IV", "out of range"} {
		if !strings.Contains(s, want) {
			t.Errorf("FormatCP56 = %q, missing %q", s, want)
		}
	}
}

func TestTypeFilter(t *testing.T) {
	f, err := ParseTypeFilter("digital")
	if err != nil {
		t.Fatal(err)
	}
	// Regresión: antes M_SP_NA_1 (1) quedaba excluido con --filter digital.
	if !f.MatchType(1) || !f.MatchType(30) || f.MatchType(13) || f.MatchLink() {
		t.Errorf("digital filter wrong")
	}
	f, _ = ParseTypeFilter("double")
	if !f.MatchType(3) || !f.MatchType(31) {
		t.Errorf("double filter must match M_DP_NA_1 and M_DP_TB_1")
	}
	f, _ = ParseTypeFilter("M_ME_NC_1, 100 ,link")
	if !f.MatchType(13) || !f.MatchType(100) || f.MatchType(36) || !f.MatchLink() {
		t.Errorf("mixed filter wrong")
	}
	f, _ = ParseTypeFilter("")
	if !f.MatchType(99) || !f.MatchLink() {
		t.Errorf("empty filter must match everything")
	}
	if _, err := ParseTypeFilter("nonsense"); err == nil {
		t.Errorf("unknown token accepted")
	}
}

// --- Decoder -----------------------------------------------------------------

var (
	master = netip.MustParseAddrPort("10.0.0.1:50000")
	slave  = netip.MustParseAddrPort("10.0.0.2:2404")
	conn   = capture.ConnKey{Client: master, Server: slave}
)

func meta(fromSlave bool, num uint64) *capture.Meta {
	m := &capture.Meta{Num: num, Time: time.Unix(1700000000, 0), Conn: conn}
	if fromSlave {
		m.Src, m.Dst, m.Role = slave, master, capture.RoleToClient
	} else {
		m.Src, m.Dst, m.Role = master, slave, capture.RoleToServer
	}
	return m
}

func measurement(ns, nr uint16, ioa byte, v float32) []byte {
	return iframe(ns, nr, cat([]byte{13, 1, 3, 0, 1, 0, ioa, 0, 0}, f32le(v), []byte{0})...)
}

func TestDecoderOutputAndSequence(t *testing.T) {
	var out bytes.Buffer
	d := NewDecoder(Options{Out: &out, K: 2})
	d.ResetConn(conn, true) // conexión observada desde el SYN
	d.HandleFrame(meta(true, 1), measurement(0, 0, 1, 1.5))
	d.HandleFrame(meta(true, 2), measurement(1, 0, 2, 2.5))
	d.HandleFrame(meta(true, 3), measurement(3, 0, 3, 3.5)) // falta N(S)=2 y supera k=2
	d.HandleFrame(meta(false, 4), sframe(9))                // confirma tramas no vistas
	s := out.String()
	for _, want := range []string{
		"M_ME_NC_1 (13)",
		"Val: 1.5  Q: good",
		"3 spont – spontaneous",
		"Slave → Master",
		"N(S) sequence gap: expected 2, got 3 (1 I-frames missing)",
		"unacknowledged I-frames exceeds k=2",
		"N(R)=9 acknowledges I-frames not seen",
		"S-frame  N(R)=9",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("output missing %q\n%s", want, s)
		}
	}
	var sum bytes.Buffer
	d.Summary(&sum)
	if !strings.Contains(sum.String(), "4 (I: 3, S: 1, U: 0)") {
		t.Errorf("summary:\n%s", sum.String())
	}
}

func TestDecoderPointFilter(t *testing.T) {
	var out bytes.Buffer
	pts, _ := filter.Parse("101", 1<<24-1)
	types, _ := ParseTypeFilter("")
	d := NewDecoder(Options{Out: &out, Points: pts, Types: types, Compact: true})
	// SQ=1: IOA 100, 101, 102 → solo se muestra 101
	d.HandleFrame(meta(true, 1), iframe(0, 0, 1, 0x80|3, 20, 0, 1, 0, 100, 0, 0, 1, 1, 1))
	d.HandleFrame(meta(false, 2), sframe(1))                 // S oculta con filtro de puntos
	d.HandleFrame(meta(true, 3), measurement(1, 0, 50, 1.0)) // IOA 50 oculto
	s := out.String()
	if !strings.Contains(s, "IOA 101") || strings.Contains(s, "IOA 100 ") || strings.Contains(s, "IOA 102") {
		t.Errorf("point filter output:\n%s", s)
	}
	if strings.Contains(s, "S-frame") || strings.Contains(s, "IOA 50") {
		t.Errorf("filtered frames shown:\n%s", s)
	}
}

func TestDecoderNegativeConfirmation(t *testing.T) {
	var out bytes.Buffer
	d := NewDecoder(Options{Out: &out})
	d.HandleFrame(meta(true, 1), iframe(0, 0, 45, 1, 0x40|7, 0, 1, 0, 1, 0, 0, 0x01))
	if !strings.Contains(out.String(), "negative confirmation") || !strings.Contains(out.String(), "NEG") {
		t.Errorf("negative confirmation not flagged:\n%s", out.String())
	}
}

func TestNewConnectionExpectsZero(t *testing.T) {
	var out bytes.Buffer
	d := NewDecoder(Options{Out: &out})
	d.ResetConn(conn, true)
	d.HandleFrame(meta(true, 1), measurement(5, 0, 1, 1))
	if !strings.Contains(out.String(), "expected 0, got 5") {
		t.Errorf("first N(S) on new connection not validated:\n%s", out.String())
	}
	// Sin SYN (captura a mitad de conexión) no se debe avisar.
	out.Reset()
	d.ResetConn(conn, false)
	d.HandleFrame(meta(true, 2), measurement(5, 0, 1, 1))
	if strings.Contains(out.String(), "⚠") {
		t.Errorf("unexpected warning mid-connection:\n%s", out.String())
	}
}

func TestNonStandardFieldSizes(t *testing.T) {
	p := Params{COTSize: 1, CASize: 1, IOASize: 2}
	// M_ME_NB_1, COT=3 (1 octeto), CA=7 (1 octeto), IOA=0x1234 (2 octetos)
	asdu := []byte{11, 1, 3, 7, 0x34, 0x12, 0xE8, 0x03, 0x00}
	a := p.ParseASDU(asdu)
	if a.Err != nil || a.Cause != 3 || a.CommonAddr != 7 || len(a.Objects) != 1 ||
		a.Objects[0].IOA != 0x1234 || a.Objects[0].Get("Val") != "1000" {
		t.Fatalf("got %+v err=%v", a, a.Err)
	}
	// Con tamaños estándar la misma ASDU no cuadra.
	if Standard.ParseASDU(asdu).Err == nil {
		t.Errorf("standard sizes should fail on a short-field ASDU")
	}
	// El framer acepta la APDU corta (ASDU de 4 octetos de cabecera).
	frame := iframe(0, 0, asdu...)
	if n, _ := p.Frame(frame); n != len(frame) {
		t.Errorf("Frame = %d, want %d", n, len(frame))
	}
	var out bytes.Buffer
	d := NewDecoder(Options{Out: &out, Params: p})
	d.HandleFrame(meta(true, 1), frame)
	mustHave := []string{"IOA 4660", "Val: 1000", "n/a (1-octet COT)", "Common address:       7"}
	for _, w := range mustHave {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output missing %q\n%s", w, out.String())
		}
	}
	for _, bad := range []Params{{0, 2, 3}, {2, 3, 3}, {2, 2, 4}} {
		if bad.Validate() == nil {
			t.Errorf("Validate(%+v) accepted", bad)
		}
	}
}
