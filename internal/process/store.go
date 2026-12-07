package process

import (
	"encoding/csv"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"iec104sniffer/internal/rotate"
)

// Options configura un Store.
type Options struct {
	Signals     *Signals        // mapa de señales (nil = sin nombres)
	JSON        *rotate.Options // registro JSON Lines (nil = no se escribe)
	PointsPath  string          // tabla de puntos CSV ("" = no se escribe)
	PointsEvery time.Duration   // reescritura periódica de la tabla (0 = solo al final)
	Log         io.Writer       // avisos (nil = os.Stderr)
}

// Store recibe los valores de los decodificadores. Todos sus métodos admiten
// un receptor nil (no hace nada), de modo que los decodificadores no
// necesitan comprobar si la exportación está activa.
type Store struct {
	o         Options
	json      *rotate.File
	points    map[Key]*point
	lastWrite time.Time
	values    uint64
	commands  uint64
	err       error // primer error del registro JSON (detiene el registro)

	// Los fallos al reescribir la tabla de puntos (típico en Windows si está
	// abierta en Excel) no detienen nada: se avisa y se reintenta.
	pointsErr    error
	pointsFailed uint64
}

type point struct {
	key                  Key
	name, unit           string
	typ, kind            string
	val                  Value // última observación de monitorización
	has                  bool
	first, last          time.Time
	updates, changes     uint64
	min, max             float64
	hasRange             bool
	causes               map[string]uint64
	commands             uint64
	lastCmd              string
	lastCmdTime          time.Time
	lastCmdCause         string
	lastCmdNeg, lastCmdV bool
}

// NewStore abre las salidas pedidas.
func NewStore(o Options) (*Store, error) {
	if o.Log == nil {
		o.Log = os.Stderr
	}
	s := &Store{o: o, points: map[Key]*point{}, lastWrite: time.Now()}
	if o.JSON != nil {
		f, err := rotate.New(*o.JSON)
		if err != nil {
			return nil, err
		}
		s.json = f
	}
	if o.PointsPath != "" {
		if err := os.MkdirAll(filepath.Dir(o.PointsPath), 0o755); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Signal busca la señal de un punto (nil si no hay mapa o no está).
func (s *Store) Signal(proto, device string, station uint32, space string, addr uint32) *Signal {
	if s == nil {
		return nil
	}
	return s.o.Signals.Lookup(proto, device, station, space, addr)
}

// Annotate completa nombre, unidad y valor de ingeniería con el mapa.
func (s *Store) Annotate(vs []Value) {
	if s == nil || s.o.Signals.Len() == 0 {
		return
	}
	for i := range vs {
		v := &vs[i]
		sig := s.o.Signals.Lookup(v.Proto, v.Device, v.Station, v.Space, v.Addr)
		if sig == nil {
			continue
		}
		v.Name, v.Unit = sig.Name, sig.Unit
		if v.HasNum {
			v.Eng, v.HasEng = sig.Eng(v.Num), true
		}
	}
}

// Record guarda los valores en el registro JSON y en la tabla de puntos.
func (s *Store) Record(vs []Value) {
	if s == nil || len(vs) == 0 {
		return
	}
	for i := range vs {
		v := &vs[i]
		s.values++
		if v.Command {
			s.commands++
		}
		s.writeJSON(v)
		s.update(v)
	}
	if s.o.PointsPath != "" && s.o.PointsEvery > 0 && time.Since(s.lastWrite) >= s.o.PointsEvery {
		s.pointsResult(s.WritePoints())
	}
}

// pointsResult registra el resultado de reescribir la tabla de puntos.
func (s *Store) pointsResult(err error) {
	if err == nil {
		if s.pointsErr != nil {
			fmt.Fprintf(s.o.Log, "%s ✅ tabla de puntos %s actualizada de nuevo\n", time.Now().Format("15:04:05"), s.o.PointsPath)
		}
		s.pointsErr = nil
		return
	}
	s.pointsFailed++
	if s.pointsErr == nil {
		fmt.Fprintf(s.o.Log, "%s ⚠ no se pudo actualizar la tabla de puntos (¿abierta en Excel?): %v; se reintentará\n",
			time.Now().Format("15:04:05"), err)
	}
	s.pointsErr = err
}

func (s *Store) keep(err error) {
	if err != nil && s.err == nil {
		s.err = err
	}
}

func (s *Store) writeJSON(v *Value) {
	if s.json == nil || s.err != nil {
		return
	}
	b, err := v.MarshalJSON()
	if err != nil {
		s.keep(err)
		return
	}
	b = append(b, '\n')
	w, _, err := s.json.Next(v.Time, len(b))
	if err == nil {
		_, err = w.Write(b)
	}
	s.keep(err)
}

func (s *Store) update(v *Value) {
	k := v.Key()
	p := s.points[k]
	if p == nil {
		p = &point{key: k, first: v.Time, causes: map[string]uint64{}}
		s.points[k] = p
	}
	if v.Name != "" {
		p.name, p.unit = v.Name, v.Unit
	}
	if v.Command {
		p.commands++
		p.lastCmd = v.Text
		p.lastCmdTime = v.Time
		p.lastCmdCause = v.Cause
		p.lastCmdNeg = v.Negative
		p.lastCmdV = true
		if p.typ == "" {
			p.typ, p.kind = v.Type, v.Kind
		}
		return
	}
	p.typ, p.kind = v.Type, v.Kind
	if p.has && (p.val.Text != v.Text || (p.val.Num != v.Num && finite(p.val.Num) && finite(v.Num))) {
		p.changes++
	}
	p.val, p.has = *v, true
	p.last = v.Time
	p.updates++
	if v.Cause != "" {
		p.causes[v.Cause]++
	}
	if f, ok := v.Best(); ok && finite(f) {
		if !p.hasRange {
			p.min, p.max, p.hasRange = f, f, true
		}
		p.min, p.max = min(p.min, f), max(p.max, f)
	}
}

// PointsHeader son las columnas de la tabla de puntos.
var PointsHeader = []string{
	"protocol", "device", "station", "space", "address", "name", "unit", "type", "kind",
	"value", "eng_value", "text", "quality", "dev_time", "first_seen", "last_seen",
	"updates", "changes", "min", "max", "causes", "commands", "last_command", "last_command_time", "last_command_cause",
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// sortedKeys ordena por protocolo, equipo, estación, espacio y dirección.
func (s *Store) sortedKeys() []Key {
	ks := slices.Collect(maps.Keys(s.points))
	sort.Slice(ks, func(i, j int) bool {
		a, b := ks[i], ks[j]
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.Station != b.Station {
			return a.Station < b.Station
		}
		if a.Space != b.Space {
			return a.Space < b.Space
		}
		return a.Addr < b.Addr
	})
	return ks
}

// WritePoints reescribe la tabla de puntos de forma atómica (fichero
// temporal + rename), de modo que un lector nunca ve un fichero a medias.
func (s *Store) WritePoints() error {
	if s == nil || s.o.PointsPath == "" {
		return nil
	}
	s.lastWrite = time.Now()
	tmp := s.o.PointsPath + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if err := s.WritePointsTo(f); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.o.PointsPath); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// WritePointsTo escribe la tabla de puntos en CSV.
func (s *Store) WritePointsTo(w io.Writer) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(PointsHeader); err != nil {
		return err
	}
	for _, k := range s.sortedKeys() {
		p := s.points[k]
		var val, eng, mn, mx string
		if p.has && p.val.HasNum {
			val = FormatNum(p.val.Num)
		}
		if p.has && p.val.HasEng {
			eng = FormatNum(p.val.Eng)
		}
		if p.hasRange {
			mn, mx = FormatNum(p.min), FormatNum(p.max)
		}
		var cs []string
		for _, c := range slices.Sorted(maps.Keys(p.causes)) {
			cs = append(cs, fmt.Sprintf("%s:%d", c, p.causes[c]))
		}
		cmdCause := p.lastCmdCause
		if p.lastCmdNeg {
			cmdCause += " NEG"
		}
		rec := []string{
			k.Proto, k.Device, strconv.FormatUint(uint64(k.Station), 10), k.Space, strconv.FormatUint(uint64(k.Addr), 10),
			p.name, p.unit, p.typ, p.kind,
			val, eng, p.val.Text, p.val.Quality, p.val.DevTime, fmtTime(p.first), fmtTime(p.last),
			strconv.FormatUint(p.updates, 10), strconv.FormatUint(p.changes, 10), mn, mx, strings.Join(cs, " "),
			strconv.FormatUint(p.commands, 10), p.lastCmd, fmtTime(p.lastCmdTime), cmdCause,
		}
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// Flush vuelca el registro JSON.
func (s *Store) Flush() {
	if s != nil && s.json != nil {
		s.keep(s.json.Flush())
	}
}

// Close escribe la tabla final y cierra el registro JSON. Devuelve el primer
// error de escritura ocurrido durante la captura.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.pointsResult(s.WritePoints())
	if s.json != nil {
		s.keep(s.json.Close())
	}
	if s.err != nil {
		return s.err
	}
	if s.pointsErr != nil {
		return fmt.Errorf("tabla de puntos: %w", s.pointsErr)
	}
	return nil
}

// Summary escribe el resumen de valores de proceso.
func (s *Store) Summary(w io.Writer) {
	if s == nil {
		return
	}
	named := 0
	for _, p := range s.points {
		if p.name != "" {
			named++
		}
	}
	fmt.Fprintln(w, "Process values")
	fmt.Fprintf(w, "   %-26s%d (commands/writes: %d)\n", "Values recorded:", s.values, s.commands)
	fmt.Fprintf(w, "   %-26s%d (named by signal map: %d of %d signals)\n", "Points seen:", len(s.points), named, s.o.Signals.Len())
	if s.json != nil {
		fmt.Fprintf(w, "   %-26s%d bytes in %d file(s) under %s\n", "Values log:", s.json.Bytes, s.json.Files, s.o.JSON.Dir)
	}
	if s.o.PointsPath != "" {
		fmt.Fprintf(w, "   %-26s%s\n", "Point table:", s.o.PointsPath)
	}
	if s.pointsFailed > 0 {
		fmt.Fprintf(w, "   %-26s%d (last error: %v)\n", "Point table write failures:", s.pointsFailed, s.pointsErr)
	}
	if s.err != nil {
		fmt.Fprintf(w, "   ⚠ write error: %v\n", s.err)
	}
}
