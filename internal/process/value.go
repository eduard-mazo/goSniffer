// Package process convierte las tramas decodificadas en valores de proceso
// (un registro por punto y por observación), les da nombre y unidades con un
// mapa de señales, y los guarda en JSON Lines y en una tabla de puntos.
package process

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"
)

// Protocolos.
const (
	IEC104 = "iec104"
	Modbus = "modbus"
)

// Espacios de direcciones Modbus.
const (
	Coils     = "co"
	Discrete  = "di"
	Holding   = "hr"
	InputRegs = "ir"
)

// Value es una observación de un punto de proceso.
type Value struct {
	Time     time.Time // marca de tiempo de captura
	Frame    uint64    // número de trama
	Proto    string    // IEC104 o Modbus
	Device   string    // IP del servidor/esclavo que contiene el punto
	Src, Dst string    // extremos de la trama
	Station  uint32    // dirección común (IEC 104) o Unit ID (Modbus)
	Space    string    // "" en IEC 104; co, di, hr, ir en Modbus
	Addr     uint32    // IOA o dirección del registro/bit
	Type     string    // M_ME_NC_1, FC03...
	Kind     string    // analog, digital, holding...
	Cause    string    // spont, per/cyc, inrogen, act... ; read/write en Modbus
	Negative bool      // confirmación negativa (P/N)
	Command  bool      // mando o escritura hacia el equipo
	Num      float64   // valor numérico
	HasNum   bool
	Text     string // valor tal como se muestra ("ON (2)", "230.5")
	Quality  string // good, IV, NT... ("" si no aplica)
	DevTime  string // etiqueta de tiempo del equipo (IEC 104)

	// Rellenados por el mapa de señales.
	Name   string
	Unit   string
	Eng    float64
	HasEng bool
}

// Key identifica un punto.
type Key struct {
	Proto   string
	Device  string
	Station uint32
	Space   string
	Addr    uint32
}

// Key devuelve la clave del punto observado.
func (v *Value) Key() Key {
	return Key{v.Proto, v.Device, v.Station, v.Space, v.Addr}
}

func (k Key) String() string {
	if k.Space != "" {
		return fmt.Sprintf("%s/%s/%d/%s/%d", k.Proto, k.Device, k.Station, k.Space, k.Addr)
	}
	return fmt.Sprintf("%s/%s/%d/%d", k.Proto, k.Device, k.Station, k.Addr)
}

// Best devuelve el valor de ingeniería si existe y, si no, el bruto.
func (v *Value) Best() (float64, bool) {
	if v.HasEng {
		return v.Eng, true
	}
	return v.Num, v.HasNum
}

func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

// FormatNum formatea un número sin ceros sobrantes.
func FormatNum(f float64) string {
	if !finite(f) {
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
	return strconv.FormatFloat(f, 'g', 10, 64)
}

// jsonValue es la forma en disco de Value (una línea JSON por observación).
type jsonValue struct {
	T        string   `json:"t"`
	Frame    uint64   `json:"frame"`
	Proto    string   `json:"proto"`
	Device   string   `json:"device"`
	Src      string   `json:"src"`
	Dst      string   `json:"dst"`
	Station  uint32   `json:"station"`
	Space    string   `json:"space,omitempty"`
	Addr     uint32   `json:"addr"`
	Type     string   `json:"type"`
	Kind     string   `json:"kind,omitempty"`
	Cause    string   `json:"cause,omitempty"`
	Negative bool     `json:"negative,omitempty"`
	Command  bool     `json:"command,omitempty"`
	Value    *float64 `json:"value,omitempty"`
	Text     string   `json:"text,omitempty"`
	Quality  string   `json:"quality,omitempty"`
	DevTime  string   `json:"dev_time,omitempty"`
	Name     string   `json:"name,omitempty"`
	Unit     string   `json:"unit,omitempty"`
	Eng      *float64 `json:"eng,omitempty"`
}

// MarshalJSON implementa json.Marshaler. Los valores no finitos (NaN, Inf)
// se omiten del campo numérico y quedan en "text".
func (v Value) MarshalJSON() ([]byte, error) {
	j := jsonValue{
		T: v.Time.UTC().Format(time.RFC3339Nano), Frame: v.Frame, Proto: v.Proto, Device: v.Device,
		Src: v.Src, Dst: v.Dst, Station: v.Station, Space: v.Space, Addr: v.Addr, Type: v.Type,
		Kind: v.Kind, Cause: v.Cause, Negative: v.Negative, Command: v.Command, Text: v.Text,
		Quality: v.Quality, DevTime: v.DevTime, Name: v.Name, Unit: v.Unit,
	}
	if v.HasNum && finite(v.Num) {
		n := v.Num
		j.Value = &n
	}
	if v.HasEng && finite(v.Eng) {
		e := v.Eng
		j.Eng = &e
	}
	return json.Marshal(j)
}
