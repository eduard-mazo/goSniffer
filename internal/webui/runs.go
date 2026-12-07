package webui

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"iec104sniffer/internal/guard"
)

// lineOverhead es lo que ocupa una Line además de su texto.
const lineOverhead = 48

// StopOnEOFEnv es la variable de entorno con la que la interfaz web lanza
// cada comando: el proceso hijo termina limpiamente (como con Ctrl+C) cuando
// se cierra su entrada estándar. Funciona igual en Windows, donde un proceso
// no puede enviar Ctrl+C a otro.
const StopOnEOFEnv = "GOSNIFFER_STOP_ON_EOF"

const (
	maxLines    = 20000   // líneas que se conservan por ejecución
	maxBytes    = 8 << 20 // y como mucho esta memoria por ejecución
	maxLineLen  = 16 << 10
	maxRuns     = 20 // ejecuciones terminadas que se conservan
	maxRunning  = 4  // ejecuciones a la vez
	stopTimeout = 8 * time.Second
)

// Estados de una ejecución.
const (
	StateRunning = "running"
	StateDone    = "done"    // terminó con código 0
	StateFailed  = "failed"  // terminó con error
	StateStopped = "stopped" // la detuvo el usuario
	StateGuarded = "guarded" // la detuvo la protección del equipo (sin memoria, CPU o disco)
)

// Line es una línea de salida. Err indica que salió por stderr (mensajes de
// estado y errores del comando, no tramas).
type Line struct {
	N    int64  `json:"n"`
	Err  bool   `json:"e,omitempty"`
	Text string `json:"t"`
}

// RunInfo es lo que la interfaz sabe de una ejecución.
type RunInfo struct {
	ID      string    `json:"id"`
	Tool    string    `json:"tool"`
	Args    []string  `json:"args"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end,omitzero"`
	State   string    `json:"state"`
	Exit    int       `json:"exit"`
	Error   string    `json:"error,omitempty"`
	Lines   int64     `json:"lines"`
	Dropped int64     `json:"dropped,omitempty"`
}

type run struct {
	mu       sync.Mutex
	info     RunInfo
	lines    []Line
	bytes    int           // memoria aproximada de lines
	notify   chan struct{} // se cierra (y se sustituye) con cada línea nueva
	stdin    io.WriteCloser
	proc     *os.Process
	stopping bool
	done     chan struct{}
}

// runs gestiona los procesos lanzados desde la interfaz.
type runs struct {
	exe     string
	workdir string
	extra   []string // opciones que se añaden a cada ejecución (las del vigía)
	mu      sync.Mutex
	byID    map[string]*run
}

func newRuns(exe, workdir string, extra []string) *runs {
	return &runs{exe: exe, workdir: workdir, extra: extra, byID: map[string]*run{}}
}

var errBusy = fmt.Errorf("ya hay %d ejecuciones en marcha: detenga alguna antes", maxRunning)

// running cuenta las ejecuciones en marcha.
func (rs *runs) running() int {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	n := 0
	for _, r := range rs.byID {
		if r.snapshot().State == StateRunning {
			n++
		}
	}
	return n
}

func newID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// start lanza el binario con args. tool es la página de la interfaz que lo pidió.
func (rs *runs) start(tool string, args []string) (*run, error) {
	if rs.running() >= maxRunning {
		return nil, errBusy
	}
	cmd := exec.Command(rs.exe, append(slices.Clone(args), rs.extra...)...)
	cmd.Dir = rs.workdir
	cmd.Env = append(os.Environ(), StopOnEOFEnv+"=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	r := &run{
		info:   RunInfo{ID: newID(), Tool: tool, Args: args, Start: time.Now(), State: StateRunning},
		notify: make(chan struct{}),
		stdin:  stdin,
		proc:   cmd.Process,
		done:   make(chan struct{}),
	}
	rs.mu.Lock()
	rs.byID[r.info.ID] = r
	rs.pruneLocked()
	rs.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); r.read(stdout, false) }()
	go func() { defer wg.Done(); r.read(stderr, true) }()
	go func() {
		wg.Wait() // Wait cierra las tuberías: primero hay que leerlas enteras
		err := cmd.Wait()
		r.finish(err)
	}()
	return r, nil
}

func (r *run) read(rd io.Reader, isErr bool) {
	br := bufio.NewReaderSize(rd, 64<<10)
	for {
		s, err := br.ReadString('\n')
		if s != "" {
			s = strings.TrimRight(s, "\r\n")
			if len(s) > maxLineLen {
				s = s[:maxLineLen] + " …"
			}
			r.add(s, isErr)
		}
		if err != nil {
			return
		}
	}
}

func (r *run) add(text string, isErr bool) {
	r.mu.Lock()
	r.lines = append(r.lines, Line{N: r.info.Lines, Err: isErr, Text: text})
	r.bytes += len(text) + lineOverhead
	r.info.Lines++
	if len(r.lines) > maxLines+maxLines/4 || r.bytes > maxBytes {
		// se queda con las maxLines últimas, y menos si no caben en maxBytes*3/4
		drop, kept := len(r.lines)-min(len(r.lines), maxLines), 0
		for i := len(r.lines) - 1; i >= drop; i-- {
			kept += len(r.lines[i].Text) + lineOverhead
			if kept > maxBytes*3/4 {
				drop = i + 1
				break
			}
		}
		for _, l := range r.lines[:drop] {
			r.bytes -= len(l.Text) + lineOverhead
		}
		r.lines = append([]Line(nil), r.lines[drop:]...)
		r.info.Dropped += int64(drop)
	}
	close(r.notify)
	r.notify = make(chan struct{})
	r.mu.Unlock()
}

func (r *run) finish(err error) {
	r.mu.Lock()
	r.info.End = time.Now()
	r.info.Exit = 0
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		r.info.Exit = ee.ExitCode()
	case err != nil:
		r.info.Exit = -1
		r.info.Error = err.Error()
	}
	switch {
	case r.info.Exit == guard.ExitCode:
		r.info.State = StateGuarded
	case r.stopping:
		r.info.State = StateStopped
	case err != nil:
		r.info.State = StateFailed
	default:
		r.info.State = StateDone
	}
	close(r.notify)
	r.notify = make(chan struct{})
	r.mu.Unlock()
	close(r.done)
}

// stop pide al proceso que termine (cierra su entrada) y lo mata si no lo
// hace a tiempo.
func (r *run) stop() {
	r.mu.Lock()
	if r.stopping || r.info.State != StateRunning {
		r.mu.Unlock()
		return
	}
	r.stopping = true
	r.mu.Unlock()
	_ = r.stdin.Close()
	go func() {
		select {
		case <-r.done:
		case <-time.After(stopTimeout):
			_ = r.proc.Kill()
		}
	}()
}

func (r *run) snapshot() RunInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.info
}

// since devuelve hasta max líneas a partir de la número from, cuántas se
// perdieron por la rotación del búfer, el canal que avisa de líneas nuevas y
// si la ejecución ya terminó.
func (r *run) since(from int64, max int) (out []Line, skipped int64, notify <-chan struct{}, ended bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := r.info.Lines - int64(len(r.lines))
	if from < first {
		skipped = first - from
		from = first
	}
	if i := int(from - first); i < len(r.lines) {
		end := min(i+max, len(r.lines))
		out = append(out, r.lines[i:end]...)
	}
	return out, skipped, r.notify, r.info.State != StateRunning
}

func (rs *runs) get(id string) *run {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.byID[id]
}

func (rs *runs) list() []RunInfo {
	rs.mu.Lock()
	all := make([]*run, 0, len(rs.byID))
	for _, r := range rs.byID {
		all = append(all, r)
	}
	rs.mu.Unlock()
	out := make([]RunInfo, len(all))
	for i, r := range all {
		out[i] = r.snapshot()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.After(out[j].Start) })
	return out
}

// remove olvida una ejecución terminada.
func (rs *runs) remove(id string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	r := rs.byID[id]
	if r == nil {
		return errNotFound
	}
	if r.snapshot().State == StateRunning {
		return errors.New("la ejecución sigue en marcha: deténgala primero")
	}
	delete(rs.byID, id)
	return nil
}

// pruneLocked olvida las ejecuciones terminadas más antiguas.
func (rs *runs) pruneLocked() {
	var ended []RunInfo
	for _, r := range rs.byID {
		if i := r.snapshot(); i.State != StateRunning {
			ended = append(ended, i)
		}
	}
	if len(ended) <= maxRuns {
		return
	}
	sort.Slice(ended, func(i, j int) bool { return ended[i].Start.Before(ended[j].Start) })
	for _, i := range ended[:len(ended)-maxRuns] {
		delete(rs.byID, i.ID)
	}
}

// stopAll detiene todo y espera (como mucho stopTimeout) a que termine.
func (rs *runs) stopAll() {
	rs.mu.Lock()
	all := make([]*run, 0, len(rs.byID))
	for _, r := range rs.byID {
		all = append(all, r)
	}
	rs.mu.Unlock()
	for _, r := range all {
		r.stop()
	}
	deadline := time.After(stopTimeout + time.Second)
	for _, r := range all {
		select {
		case <-r.done:
		case <-deadline:
			return
		}
	}
}
