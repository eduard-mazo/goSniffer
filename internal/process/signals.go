package process

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Signal describe un punto: nombre, unidad, escalado y, en Modbus, cómo
// interpretar los registros.
type Signal struct {
	Name     string
	Unit     string
	Scale    float64 // ingeniería = bruto × Scale + Offset
	Offset   float64
	DataType string // Modbus: u16 (defecto), i16, u32, i32, f32
	Order    string // Modbus 32 bits: abcd (defecto), cdab, badc, dcba
}

// Words devuelve cuántos registros ocupa la señal (1 o 2).
func (s *Signal) Words() int {
	switch s.DataType {
	case "u32", "i32", "f32":
		return 2
	}
	return 1
}

// Eng aplica el escalado.
func (s *Signal) Eng(raw float64) float64 { return raw*s.Scale + s.Offset }

// Describe devuelve "Nombre = 230.5 kV" (o solo el nombre si no hay número).
func (s *Signal) Describe(raw float64, hasNum bool) string {
	if !hasNum {
		return s.Name
	}
	out := s.Name + " = " + FormatNum(s.Eng(raw))
	if s.Unit != "" {
		out += " " + s.Unit
	}
	return out
}

type sigKey struct {
	proto   string
	device  string // "" = cualquiera
	station int64  // -1 = cualquiera
	space   string
	addr    uint32
}

// Signals es un mapa de señales cargado de CSV.
type Signals struct {
	m map[sigKey]*Signal
}

// Len devuelve el número de señales.
func (s *Signals) Len() int {
	if s == nil {
		return 0
	}
	return len(s.m)
}

// Lookup busca la señal de un punto: primero con equipo y estación exactos y
// después con comodines.
func (s *Signals) Lookup(proto, device string, station uint32, space string, addr uint32) *Signal {
	if s == nil || len(s.m) == 0 {
		return nil
	}
	for _, k := range []sigKey{
		{proto, device, int64(station), space, addr},
		{proto, "", int64(station), space, addr},
		{proto, device, -1, space, addr},
		{proto, "", -1, space, addr},
	} {
		if sig := s.m[k]; sig != nil {
			return sig
		}
	}
	return nil
}

var spaceAliases = map[string]string{
	"co": Coils, "coil": Coils, "coils": Coils, "0x": Coils,
	"di": Discrete, "discrete": Discrete, "input": Discrete, "inputs": Discrete, "1x": Discrete,
	"hr": Holding, "holding": Holding, "4x": Holding,
	"ir": InputRegs, "input_register": InputRegs, "input-register": InputRegs, "3x": InputRegs,
}

// LoadSignals lee un mapa de señales CSV desde un fichero.
func LoadSignals(path string) (*Signals, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := ParseSignals(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// ParseSignals lee un mapa de señales CSV. La primera fila no comentada es la
// cabecera; columnas reconocidas (el orden es libre, solo las tres primeras
// son obligatorias):
//
//	protocol  iec104 | modbus
//	station   dirección común (IEC 104) o Unit ID (Modbus); vacío o * = cualquiera
//	address   IOA o dirección del registro/bit (base 0, como en la trama)
//	space     Modbus: co, di, hr, ir (defecto hr)
//	device    IP del equipo; vacío = cualquiera
//	name, unit, scale (defecto 1), offset (defecto 0)
//	datatype  Modbus: u16, i16, u32, i32, f32
//	order     Modbus 32 bits: abcd, cdab, badc, dcba
//
// Las líneas que empiezan por # y las vacías se ignoran.
func ParseSignals(r io.Reader) (*Signals, error) {
	cr := csv.NewReader(r)
	cr.Comment = '#'
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	header, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return &Signals{m: map[sigKey]*Signal{}}, nil
	}
	if err != nil {
		return nil, err
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	for _, req := range []string{"protocol", "station", "address"} {
		if _, ok := col[req]; !ok {
			return nil, fmt.Errorf("falta la columna %q en la cabecera", req)
		}
	}
	out := &Signals{m: map[sigKey]*Signal{}}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		line, _ := cr.FieldPos(0)
		get := func(name string) string {
			if i, ok := col[name]; ok && i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
			return ""
		}
		if strings.Join(rec, "") == "" {
			continue
		}
		k, sig, err := parseSignal(get)
		if err != nil {
			return nil, fmt.Errorf("línea %d: %w", line, err)
		}
		if _, dup := out.m[k]; dup {
			return nil, fmt.Errorf("línea %d: señal duplicada", line)
		}
		out.m[k] = sig
	}
}

func parseSignal(get func(string) string) (sigKey, *Signal, error) {
	var k sigKey
	k.proto = strings.ToLower(get("protocol"))
	if k.proto != IEC104 && k.proto != Modbus {
		return k, nil, fmt.Errorf("protocolo %q no válido (iec104 o modbus)", get("protocol"))
	}
	if st := get("station"); st == "" || st == "*" {
		k.station = -1
	} else {
		n, err := strconv.ParseUint(st, 10, 32)
		if err != nil {
			return k, nil, fmt.Errorf("station %q no válida", st)
		}
		k.station = int64(n)
	}
	a, err := strconv.ParseUint(get("address"), 10, 32)
	if err != nil {
		return k, nil, fmt.Errorf("address %q no válida", get("address"))
	}
	k.addr = uint32(a)
	if d := get("device"); d != "" && d != "*" {
		ip, err := netip.ParseAddr(d)
		if err != nil {
			return k, nil, fmt.Errorf("device %q no es una IP", d)
		}
		k.device = ip.Unmap().String()
	}
	sig := &Signal{Name: get("name"), Unit: get("unit"), Scale: 1}
	if sig.Name == "" {
		sig.Name = fmt.Sprintf("%s %d", k.proto, k.addr)
	}
	if s := get("scale"); s != "" {
		if sig.Scale, err = strconv.ParseFloat(s, 64); err != nil || math.IsNaN(sig.Scale) {
			return k, nil, fmt.Errorf("scale %q no válida", s)
		}
	}
	if s := get("offset"); s != "" {
		if sig.Offset, err = strconv.ParseFloat(s, 64); err != nil || math.IsNaN(sig.Offset) {
			return k, nil, fmt.Errorf("offset %q no válido", s)
		}
	}
	if k.proto == Modbus {
		sp := strings.ToLower(get("space"))
		if sp == "" {
			sp = Holding
		}
		if k.space = spaceAliases[sp]; k.space == "" {
			return k, nil, fmt.Errorf("space %q no válido (co, di, hr, ir)", sp)
		}
		sig.DataType = strings.ToLower(get("datatype"))
		switch sig.DataType {
		case "":
			sig.DataType = "u16"
		case "u16", "i16", "u32", "i32", "f32":
		default:
			return k, nil, fmt.Errorf("datatype %q no válido (u16, i16, u32, i32, f32)", sig.DataType)
		}
		if (k.space == Coils || k.space == Discrete) && sig.DataType != "u16" {
			return k, nil, errors.New("las bobinas y entradas discretas no llevan datatype")
		}
		sig.Order = strings.ToLower(get("order"))
		switch sig.Order {
		case "":
			sig.Order = "abcd"
		case "abcd", "cdab", "badc", "dcba":
		default:
			return k, nil, fmt.Errorf("order %q no válido (abcd, cdab, badc, dcba)", sig.Order)
		}
	}
	return k, sig, nil
}
