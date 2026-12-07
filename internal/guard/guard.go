// Package guard protege el equipo donde corre goSniffer. En producción ese
// equipo tiene otra misión (SCADA, pasarela, HMI) y goSniffer no debe
// quitarle recursos: corre con prioridad baja y con pocos núcleos, y un
// vigía mide cada pocos segundos la memoria libre, la CPU del equipo, la
// memoria propia y el disco donde se escribe. Si algo pasa del límite de
// forma sostenida, la captura se detiene limpiamente (cierra sus ficheros)
// en lugar de competir con el equipo.
package guard

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"iec104sniffer/internal/rotate"
)

// ExitCode es el código de salida de un comando detenido por el vigía: la
// interfaz web lo distingue de un error y Windows lo trata como un fallo,
// así que el servicio vuelve a arrancar cuando haya recursos.
const ExitCode = 3

// ErrTripped envuelve el motivo por el que se detuvo un comando.
var ErrTripped = errors.New("protección del equipo")

// Estados.
const (
	OK   = "ok"
	Warn = "warn"
	Stop = "stop"
)

// Amount es un umbral en porcentaje o en bytes. El cero lo desactiva.
type Amount struct {
	Pct   float64
	Bytes int64
}

// ParseAmount lee «10%», «512MB» o «0» (desactivado).
func ParseAmount(s string) (Amount, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return Amount{}, nil
	}
	if p, ok := strings.CutSuffix(s, "%"); ok {
		v, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
		if err != nil || v < 0 || v >= 100 {
			return Amount{}, fmt.Errorf("porcentaje no válido %q", s)
		}
		return Amount{Pct: v}, nil
	}
	b, err := rotate.ParseSize(s)
	if err != nil {
		return Amount{}, err
	}
	return Amount{Bytes: b}, nil
}

func (a Amount) String() string {
	switch {
	case a.Pct > 0:
		return strconv.FormatFloat(a.Pct, 'f', -1, 64) + "%"
	case a.Bytes > 0:
		return FormatBytes(uint64(a.Bytes))
	}
	return "0"
}

// Off indica que el umbral está desactivado.
func (a Amount) Off() bool { return a.Pct <= 0 && a.Bytes <= 0 }

// limit devuelve los bytes libres mínimos sobre un total.
func (a Amount) limit(total uint64) uint64 {
	if a.Pct > 0 {
		return uint64(float64(total) * a.Pct / 100)
	}
	return uint64(max(a.Bytes, 0))
}

// Limits son los umbrales del vigía.
type Limits struct {
	Interval    time.Duration // cada cuánto se mide (5 s)
	MinFreeMem  Amount        // memoria libre mínima del equipo
	MaxSelfMem  int64         // memoria máxima de goSniffer (0 = sin límite)
	MaxCPU      float64       // % de CPU del equipo sostenido durante CPUWindow (0 = sin límite)
	CPUWindow   time.Duration // 2 min
	MinFreeDisk Amount        // espacio libre mínimo donde se escribe
	Paths       []string      // ficheros o carpetas donde se escribe
}

// Disk es el estado de un volumen donde se escribe.
type Disk struct {
	Path    string  `json:"path"`
	Free    uint64  `json:"free"`
	FreePct float64 `json:"freePct"`
}

// Status es una medida y su veredicto.
type Status struct {
	State  string    `json:"state"` // ok, warn o stop
	Reason string    `json:"reason,omitempty"`
	MemPct float64   `json:"mem"`  // memoria del equipo en uso (%), -1 si no se sabe
	CPUPct float64   `json:"cpu"`  // CPU del equipo en uso (%), -1 si no se sabe
	Self   uint64    `json:"self"` // memoria de este proceso
	Disks  []Disk    `json:"disks,omitempty"`
	Time   time.Time `json:"time"`
}

// probe mide el sistema (sys_*.go; los tests lo sustituyen).
type probe interface {
	memory() (total, avail uint64, err error)
	cpuTimes() (idle, total uint64, err error)
	disk(path string) (total, free uint64, err error)
	self() uint64
}

// Guard es el vigía.
type Guard struct {
	l     Limits
	p     probe
	mu    sync.Mutex
	last  Status
	prevI uint64 // tiempos de CPU de la medida anterior
	prevT uint64
	prevW time.Time // y cuándo se tomó
	// minGap es el tiempo mínimo entre medidas de CPU: con menos, la cifra no
	// es fiable y se omite (un segundo con el sistema real; cero en los tests)
	minGap time.Duration
	cpu    []float64 // últimas medidas de CPU, una por intervalo
	// medidas seguidas por encima del límite: así un pico breve no detiene nada
	lowMem, highSelf, lowDisk int
}

// Medidas seguidas necesarias para detener.
const (
	memSamples  = 3
	selfSamples = 2
	diskSamples = 2
)

// New crea un vigía con las medidas del sistema.
func New(l Limits) *Guard {
	g := newWith(l, sysProbe{})
	g.minGap = time.Second
	return g
}

func newWith(l Limits, p probe) *Guard {
	if l.Interval <= 0 {
		l.Interval = 5 * time.Second
	}
	if l.CPUWindow <= 0 {
		l.CPUWindow = 2 * time.Minute
	}
	g := &Guard{l: l, p: p, last: Status{State: OK, MemPct: -1, CPUPct: -1}}
	g.prevI, g.prevT, _ = p.cpuTimes()
	g.prevW = time.Now()
	return g
}

// Status devuelve la última medida.
func (g *Guard) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.last
}

// Preflight mide una vez y devuelve un error si el equipo ya está por debajo
// de los mínimos de memoria o disco: no tiene sentido arrancar.
func (g *Guard) Preflight() error {
	g.mu.Lock()
	g.lowMem, g.lowDisk = memSamples-1, diskSamples-1
	g.mu.Unlock()
	if s := g.Sample(); s.State == Stop {
		return fmt.Errorf("%w: %s", ErrTripped, s.Reason)
	}
	g.mu.Lock()
	g.lowMem, g.lowDisk = 0, 0
	g.mu.Unlock()
	return nil
}

// Sample mide y evalúa. Se llama cada Interval.
func (g *Guard) Sample() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := Status{State: OK, MemPct: -1, CPUPct: -1, Time: time.Now(), Self: g.p.self()}
	var stop, warn []string

	// Memoria del equipo
	if total, avail, err := g.p.memory(); err == nil && total > 0 {
		s.MemPct = 100 * float64(total-min(avail, total)) / float64(total)
		if !g.l.MinFreeMem.Off() {
			lim := g.l.MinFreeMem.limit(total)
			if avail < lim {
				g.lowMem++
			} else {
				g.lowMem = 0
			}
			msg := fmt.Sprintf("memoria libre del equipo %s (mínimo %s)", FormatBytes(avail), g.l.MinFreeMem)
			switch {
			case g.lowMem >= memSamples:
				stop = append(stop, msg)
			case avail < 2*lim:
				warn = append(warn, msg)
			}
		}
	}

	// Memoria propia
	if g.l.MaxSelfMem > 0 {
		lim := uint64(g.l.MaxSelfMem)
		if s.Self > lim {
			g.highSelf++
		} else {
			g.highSelf = 0
		}
		msg := fmt.Sprintf("goSniffer usa %s de memoria (máximo %s)", FormatBytes(s.Self), FormatBytes(lim))
		switch {
		case g.highSelf >= selfSamples:
			stop = append(stop, msg)
		case s.Self > lim*8/10:
			warn = append(warn, msg)
		}
	}

	// CPU del equipo: media de la ventana, solo cuando la ventana está llena
	if idle, total, err := g.p.cpuTimes(); err == nil && total > g.prevT && time.Since(g.prevW) >= g.minGap {
		dt := float64(total - g.prevT)
		di := float64(min(idle-min(idle, g.prevI), total-g.prevT))
		s.CPUPct = 100 * (dt - di) / dt
		g.prevI, g.prevT, g.prevW = idle, total, time.Now()
		n := max(1, int(g.l.CPUWindow/g.l.Interval))
		g.cpu = append(g.cpu, s.CPUPct)
		if len(g.cpu) > n {
			g.cpu = g.cpu[len(g.cpu)-n:]
		}
		if g.l.MaxCPU > 0 {
			avg := 0.0
			for _, v := range g.cpu {
				avg += v
			}
			avg /= float64(len(g.cpu))
			switch {
			case len(g.cpu) == n && avg >= g.l.MaxCPU:
				stop = append(stop, fmt.Sprintf("CPU del equipo al %.0f %% durante %s (máximo %.0f %%)", avg, g.l.CPUWindow, g.l.MaxCPU))
			case s.CPUPct >= g.l.MaxCPU:
				warn = append(warn, fmt.Sprintf("CPU del equipo al %.0f %%", s.CPUPct))
			}
		}
	}

	// Disco donde se escribe
	low := false
	for _, p := range g.l.Paths {
		total, free, err := g.p.disk(existing(p))
		if err != nil || total == 0 {
			continue
		}
		d := Disk{Path: p, Free: free, FreePct: 100 * float64(free) / float64(total)}
		s.Disks = append(s.Disks, d)
		if g.l.MinFreeDisk.Off() {
			continue
		}
		lim := g.l.MinFreeDisk.limit(total)
		msg := fmt.Sprintf("espacio libre en %s %s (mínimo %s)", volumeOf(p), FormatBytes(free), g.l.MinFreeDisk)
		if free < lim {
			low = true
			if g.lowDisk+1 >= diskSamples {
				stop = append(stop, msg)
			} else {
				warn = append(warn, msg)
			}
		} else if free < 2*lim {
			warn = append(warn, msg)
		}
	}
	if low {
		g.lowDisk++
	} else {
		g.lowDisk = 0
	}

	switch {
	case len(stop) > 0:
		s.State, s.Reason = Stop, stop[0]
	case len(warn) > 0:
		s.State, s.Reason = Warn, warn[0]
	}
	g.last = s
	return s
}

// existing devuelve la carpeta existente más cercana a p (el fichero o la
// carpeta de salida puede no existir todavía).
func existing(p string) string {
	p, _ = filepath.Abs(p)
	for {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		parent := filepath.Dir(p)
		if parent == p {
			return p
		}
		p = parent
	}
}

func volumeOf(p string) string {
	if v := filepath.VolumeName(existing(p)); v != "" {
		return v
	}
	return existing(p)
}

// FormatBytes escribe un tamaño legible (1.5 GB).
func FormatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	exp := int(math.Log(float64(b)) / math.Log(unit))
	exp = min(exp, 4)
	v := float64(b) / math.Pow(unit, float64(exp))
	return strconv.FormatFloat(v, 'f', 1, 64) + " " + [...]string{"", "KB", "MB", "GB", "TB"}[exp]
}

// Self son los límites del propio proceso, que se aplican al arrancar.
type Self struct {
	CPUs        int   // núcleos que puede usar Go (0 = la mitad del equipo)
	MaxMem      int64 // memoria máxima: el recolector trabaja más al acercarse
	LowPriority bool  // prioridad por debajo de lo normal (la heredan los hijos)
}

// Apply aplica los límites al proceso. Las variables GOMAXPROCS y GOMEMLIMIT,
// si están puestas, mandan.
func Apply(s Self) error {
	if os.Getenv("GOMAXPROCS") == "" {
		n := s.CPUs
		if n <= 0 {
			n = max(1, runtime.NumCPU()/2)
		}
		runtime.GOMAXPROCS(min(n, runtime.NumCPU()))
	}
	if os.Getenv("GOMEMLIMIT") == "" && s.MaxMem > 0 {
		debug.SetMemoryLimit(s.MaxMem * 7 / 10)
	}
	if s.LowPriority {
		return lowerPriority()
	}
	return nil
}

// Watch mide cada Interval hasta que ctx termine y llama a f con cada medida.
func (g *Guard) Watch(ctx context.Context, f func(Status)) {
	t := time.NewTicker(g.l.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f(g.Sample())
		}
	}
}
