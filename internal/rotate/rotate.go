// Package rotate escribe ficheros que se rotan por tamaño o por tiempo y
// aplica una política de retención (antigüedad, número de ficheros, espacio).
//
// Lo usan la grabación de capturas en bruto (pcap) y el registro de valores
// de proceso (JSON Lines). El llamante pide el escritor con Next antes de cada
// registro, de modo que un registro nunca queda partido entre dos ficheros.
package rotate

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Options configura un File.
type Options struct {
	Dir    string // directorio de salida (se crea si no existe)
	Prefix string // prefijo del nombre, p.ej. "capture"
	Ext    string // extensión con punto, p.ej. ".pcap"

	// Timestamped da a cada fichero un nombre con su hora de inicio
	// (prefix-20261205T101501Z.ext). Si es false y no hay rotación, se
	// escribe siempre en Dir/Prefix+Ext añadiendo al final (Append).
	Timestamped bool

	MaxSize int64         // rotar al superar este tamaño (0 = sin límite)
	Every   time.Duration // rotar en cada múltiplo de este intervalo (0 = nunca)

	// Retención, aplicada cada vez que se abre un fichero nuevo (el abierto
	// nunca se borra, así que el uso real puede superar MaxBytes en hasta MaxSize).
	KeepAge  time.Duration // borrar ficheros más antiguos (0 = sin límite)
	MaxFiles int           // conservar como mucho este número de ficheros (0 = sin límite)
	MaxBytes int64         // conservar como mucho este espacio en total (0 = sin límite)

	// Now permite fijar el reloj en pruebas (por defecto time.Now). Solo se
	// usa para la retención por antigüedad.
	Now func() time.Time
}

// Rotating indica si hay alguna condición de rotación.
func (o Options) Rotating() bool { return o.MaxSize > 0 || o.Every > 0 }

// File es un fichero de salida con rotación. No es seguro para uso concurrente.
type File struct {
	o       Options
	f       *os.File
	bw      *bufio.Writer
	path    string
	size    int64
	start   time.Time // hora (del registro) en que se abrió
	flushed time.Time

	Files   int   // ficheros abiertos
	Bytes   int64 // bytes escritos en total
	Removed int   // ficheros borrados por la retención
}

// New valida las opciones y crea el directorio. El primer fichero se abre
// con la primera llamada a Next.
func New(o Options) (*File, error) {
	if o.Prefix == "" {
		return nil, errors.New("rotate: falta el prefijo")
	}
	if o.Dir == "" {
		o.Dir = "."
	}
	if o.Rotating() {
		o.Timestamped = true
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return nil, err
	}
	return &File{o: o}, nil
}

// Next devuelve el escritor para un registro de n bytes con hora t. Si abre
// un fichero nuevo devuelve isNew = true: el llamante debe escribir antes la
// cabecera del formato (p.ej. la de pcap).
func (r *File) Next(t time.Time, n int) (w io.Writer, isNew bool, err error) {
	if r.f != nil && r.needRotate(t, n) {
		if err := r.closeCurrent(); err != nil {
			return nil, false, err
		}
	}
	if r.f == nil {
		if err := r.open(t); err != nil {
			return nil, false, err
		}
		isNew = true
	}
	r.size += int64(n)
	r.Bytes += int64(n)
	if time.Since(r.flushed) > time.Second {
		r.flushed = time.Now()
		if err := r.bw.Flush(); err != nil {
			return nil, false, err
		}
	}
	return r.bw, isNew, nil
}

// Account suma bytes escritos fuera del registro anunciado a Next (cabeceras).
func (r *File) Account(n int) {
	r.size += int64(n)
	r.Bytes += int64(n)
}

func (r *File) needRotate(t time.Time, n int) bool {
	if r.o.MaxSize > 0 && r.size > 0 && r.size+int64(n) > r.o.MaxSize {
		return true
	}
	if r.o.Every > 0 && !t.Before(r.start.Truncate(r.o.Every).Add(r.o.Every)) {
		return true
	}
	return false
}

// Path devuelve el fichero abierto ("" si ninguno).
func (r *File) Path() string { return r.path }

func (r *File) open(t time.Time) error {
	var path string
	flag := os.O_CREATE | os.O_WRONLY
	if r.o.Timestamped {
		base := r.o.Prefix + "-" + t.UTC().Format("20060102T150405Z")
		path = filepath.Join(r.o.Dir, base+r.o.Ext)
		for i := 1; exists(path); i++ {
			// "_" ordena después de "." : el orden alfabético sigue siendo cronológico.
			path = filepath.Join(r.o.Dir, fmt.Sprintf("%s_%03d%s", base, i, r.o.Ext))
		}
		flag |= os.O_EXCL
	} else {
		path = filepath.Join(r.o.Dir, r.o.Prefix+r.o.Ext)
		flag |= os.O_APPEND
	}
	f, err := os.OpenFile(path, flag, 0o644)
	if err != nil {
		return err
	}
	r.f, r.path, r.size, r.start = f, path, 0, t
	if r.bw == nil {
		r.bw = bufio.NewWriterSize(f, 256<<10)
	} else {
		r.bw.Reset(f)
	}
	r.flushed = time.Now()
	r.Files++
	r.prune()
	return nil
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func (r *File) closeCurrent() error {
	if r.f == nil {
		return nil
	}
	err := r.bw.Flush()
	if cerr := r.f.Close(); err == nil {
		err = cerr
	}
	r.f, r.path = nil, ""
	return err
}

// Flush vuelca el búfer al disco.
func (r *File) Flush() error {
	if r.f == nil {
		return nil
	}
	r.flushed = time.Now()
	return r.bw.Flush()
}

// Close cierra el fichero abierto.
func (r *File) Close() error { return r.closeCurrent() }

// prune aplica la retención a los ficheros con nombre fechado del mismo
// prefijo y extensión, sin tocar nunca el abierto.
func (r *File) prune() {
	if !r.o.Timestamped || (r.o.KeepAge <= 0 && r.o.MaxFiles <= 0 && r.o.MaxBytes <= 0) {
		return
	}
	ents, err := os.ReadDir(r.o.Dir)
	if err != nil {
		return
	}
	type fi struct {
		path string
		size int64
		mod  time.Time
	}
	var files []fi
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, r.o.Prefix+"-") || !strings.HasSuffix(name, r.o.Ext) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, fi{filepath.Join(r.o.Dir, name), info.Size(), info.ModTime()})
	}
	// Los nombres llevan la hora de inicio: orden alfabético = cronológico.
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	var total int64
	for _, f := range files {
		total += f.size
	}
	now := r.o.Now()
	count := len(files)
	for _, f := range files {
		if f.path == r.path {
			continue
		}
		old := r.o.KeepAge > 0 && now.Sub(f.mod) > r.o.KeepAge
		tooMany := r.o.MaxFiles > 0 && count > r.o.MaxFiles
		tooBig := r.o.MaxBytes > 0 && total > r.o.MaxBytes
		if !old && !tooMany && !tooBig {
			continue
		}
		if os.Remove(f.path) == nil {
			r.Removed++
			count--
			total -= f.size
		}
	}
}

// ParseSize interpreta tamaños como "500KB", "100MB", "2GB" o "1048576"
// (múltiplos binarios: 1KB = 1024 bytes). "" o "0" = sin límite.
func ParseSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return 0, nil
	}
	mult := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"TB", 1 << 40}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"T", 1 << 40}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1}} {
		if rest, ok := strings.CutSuffix(s, u.suf); ok {
			s, mult = strings.TrimSpace(rest), u.m
			break
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("tamaño no válido %q (ej.: 100MB, 2GB)", s)
	}
	return int64(f * float64(mult)), nil
}

// ParseAge interpreta duraciones de Go ("90m", "12h") y además días y
// semanas ("7d", "2w"). "" o "0" = sin límite.
func ParseAge(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	for suf, unit := range map[string]time.Duration{"d": 24 * time.Hour, "w": 7 * 24 * time.Hour} {
		if rest, ok := strings.CutSuffix(s, suf); ok {
			n, err := strconv.ParseFloat(rest, 64)
			if err != nil || n < 0 {
				return 0, fmt.Errorf("duración no válida %q", s)
			}
			return time.Duration(n * float64(unit)), nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("duración no válida %q (ej.: 12h, 7d, 2w)", s)
	}
	return d, nil
}
