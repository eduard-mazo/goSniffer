package iec104

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// StartByte es el octeto de inicio de toda APDU.
const StartByte = 0x68

// Format es el formato de la APCI.
type Format int

const (
	FormatI Format = iota
	FormatS
	FormatU
)

func (f Format) String() string {
	return [...]string{"I", "S", "U"}[f]
}

// APDU es una trama IEC 104 decodificada.
type APDU struct {
	Length int // octeto de longitud (APCI de control + ASDU)
	Format Format
	SendSeq,
	RecvSeq uint16 // N(S), N(R)
	U    UFunc
	ASDU *ASDU
	Raw  []byte
}

// ASDU es la unidad de datos de aplicación.
type ASDU struct {
	TypeID     byte
	SQ         bool
	Count      int
	Cause      byte
	Negative   bool // P/N
	Test       bool // T
	Originator byte
	CommonAddr uint16
	Objects    []InfoObject
	Err        error  // ASDU mal formada, truncada o de tipo desconocido
	Undecoded  []byte // datos no decodificados (tipo desconocido o sobrantes)
}

// Params son los tamaños de campo de la ASDU. IEC 104 fija COT=2, CA=2 e
// IOA=3, pero hay equipos (y perfiles derivados de 101) que usan otros.
type Params struct {
	COTSize int // 1 (sin dirección de origen) o 2
	CASize  int // 1 o 2
	IOASize int // 1, 2 o 3
}

// Standard son los tamaños normativos de IEC 60870-5-104.
var Standard = Params{COTSize: 2, CASize: 2, IOASize: 3}

// Validate comprueba que los tamaños sean admisibles.
func (p Params) Validate() error {
	if p.COTSize < 1 || p.COTSize > 2 {
		return fmt.Errorf("tamaño de COT %d no válido (1 o 2)", p.COTSize)
	}
	if p.CASize < 1 || p.CASize > 2 {
		return fmt.Errorf("tamaño de CA %d no válido (1 o 2)", p.CASize)
	}
	if p.IOASize < 1 || p.IOASize > 3 {
		return fmt.Errorf("tamaño de IOA %d no válido (1, 2 o 3)", p.IOASize)
	}
	return nil
}

func (p Params) headerLen() int { return 2 + p.COTSize + p.CASize }

// Frame implementa tcpstream.Framer para IEC 104 con tamaños estándar.
func Frame(buf []byte) (n, skip int) { return Standard.Frame(buf) }

// Frame implementa tcpstream.Framer para IEC 104. Valida la APCI completa
// para resincronizar con fiabilidad tras una pérdida de captura.
func (p Params) Frame(buf []byte) (n, skip int) {
	if buf[0] != StartByte {
		if i := bytes.IndexByte(buf[1:], StartByte); i >= 0 {
			return 0, i + 1
		}
		return 0, len(buf)
	}
	if len(buf) < 2 {
		return 0, 0
	}
	l := int(buf[1])
	if l < 4 || l > 253 {
		return 0, 1
	}
	if len(buf) < 6 {
		return 0, 0
	}
	if !validAPCI(l, buf[2], buf[4], p.headerLen()) {
		return 0, 1
	}
	if len(buf) < 2+l {
		return 0, 0
	}
	return 2 + l, 0
}

func validAPCI(l int, c1, c3 byte, minASDU int) bool {
	switch {
	case c1&0x01 == 0: // I: N(S) y N(R) con bit 0 a 0; al menos la cabecera de ASDU
		return c3&0x01 == 0 && l >= 4+minASDU
	case c1&0x03 == 0x01: // S
		return l == 4 && c1 == 0x01 && c3&0x01 == 0
	default: // U
		_, ok := uNames[UFunc(c1)]
		return ok && l == 4
	}
}

// ParseAPDU decodifica una trama completa con tamaños estándar.
func ParseAPDU(b []byte) (*APDU, error) { return Standard.ParseAPDU(b) }

// ParseAPDU decodifica una trama completa (tal como la devuelve Frame).
func (p Params) ParseAPDU(b []byte) (*APDU, error) {
	if len(b) < 6 || b[0] != StartByte {
		return nil, fmt.Errorf("APDU too short or bad start byte")
	}
	a := &APDU{Length: int(b[1]), Raw: b}
	c1 := b[2]
	switch {
	case c1&0x01 == 0:
		a.Format = FormatI
		a.SendSeq = binary.LittleEndian.Uint16(b[2:4]) >> 1
		a.RecvSeq = binary.LittleEndian.Uint16(b[4:6]) >> 1
		a.ASDU = p.ParseASDU(b[6:])
	case c1&0x03 == 0x01:
		a.Format = FormatS
		a.RecvSeq = binary.LittleEndian.Uint16(b[4:6]) >> 1
	default:
		a.Format = FormatU
		a.U = UFunc(c1)
	}
	return a, nil
}

// ParseASDU decodifica una ASDU con los tamaños estándar de 104
// (COT 2 octetos, dirección común 2 octetos, IOA 3 octetos).
func ParseASDU(b []byte) *ASDU { return Standard.ParseASDU(b) }

// ParseASDU decodifica una ASDU con los tamaños de campo indicados.
func (p Params) ParseASDU(b []byte) *ASDU {
	a := &ASDU{}
	hl := p.headerLen()
	if len(b) < hl {
		a.Err = fmt.Errorf("ASDU header truncated (%d bytes)", len(b))
		a.Undecoded = b
		return a
	}
	a.TypeID = b[0]
	a.SQ = b[1]&0x80 != 0
	a.Count = int(b[1] & 0x7F)
	a.Cause = b[2] & 0x3F
	a.Negative = b[2]&0x40 != 0
	a.Test = b[2]&0x80 != 0
	if p.COTSize == 2 {
		a.Originator = b[3]
	}
	ca := b[2+p.COTSize : hl]
	a.CommonAddr = uint16(ca[0])
	if p.CASize == 2 {
		a.CommonAddr = binary.LittleEndian.Uint16(ca)
	}

	def, ok := typeDefs[a.TypeID]
	if !ok {
		a.Err = fmt.Errorf("unknown type identification %d", a.TypeID)
		a.Undecoded = b[hl:]
		return a
	}
	r := &reader{b: b[hl:]}
	var base uint32
	for i := 0; i < a.Count; i++ {
		var ioa uint32
		if !a.SQ || i == 0 {
			ioa = r.ioa(p.IOASize)
			base = ioa
		} else {
			ioa = base + uint32(i)
		}
		o := InfoObject{IOA: ioa}
		def.decode(r, &o)
		if r.err != nil {
			a.Err = fmt.Errorf("information object %d of %d truncated", i+1, a.Count)
			break
		}
		a.Objects = append(a.Objects, o)
	}
	if r.err == nil && r.remaining() > 0 {
		a.Err = fmt.Errorf("%d unexpected trailing bytes", r.remaining())
		a.Undecoded = r.b[r.off:]
	}
	return a
}
