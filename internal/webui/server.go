// Package webui sirve la interfaz web embebida de goSniffer: formularios para
// todos los comandos, la salida de cada ejecución en directo, la tabla de
// puntos y los ajustes del usuario. Cada ejecución es un proceso hijo del
// mismo binario, así que la interfaz hace exactamente lo que haría la línea
// de comandos.
package webui

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"iec104sniffer/internal/guard"
)

// static es la interfaz compilada desde web/ (make web: Vue + Vite). En git
// solo está fallback.html, que se sirve si se compiló el binario sin ella.
//
//go:embed static
var staticFiles embed.FS

var errNotFound = errors.New("no existe")

// Command describe un comando de la CLI y sus opciones (los formularios se
// rellenan con estos valores por defecto y textos de ayuda).
type Command struct {
	Path  string `json:"path"` // p.ej. "sniff iec104"
	Short string `json:"short"`
	Flags []Flag `json:"flags"`
}

// Flag es una opción de un comando.
type Flag struct {
	Name    string `json:"name"`
	Short   string `json:"short,omitempty"`
	Type    string `json:"type"` // string, bool, int, duration...
	Default string `json:"default"`
	Usage   string `json:"usage"`
}

// Interface es una interfaz de captura.
type Interface struct {
	Name        string   `json:"name"`
	Friendly    string   `json:"friendly,omitempty"`
	Description string   `json:"description,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
}

// Options configura el servidor.
type Options struct {
	Exe      string    // binario que se lanza en cada ejecución
	ExeName  string    // nombre que se muestra en la línea de comandos
	Workdir  string    // directorio de trabajo de las ejecuciones
	Settings string    // fichero JSON de ajustes del usuario
	Token    string    // si no está vacío, cada petición a /api lo exige
	Commands []Command // comandos que la interfaz puede lanzar
	// Allowed comprueba que una línea de argumentos es un comando permitido.
	Allowed func(args []string) error
	// Interfaces lista las interfaces de captura.
	Interfaces func() ([]Interface, error)
	GOOS       string
	// Loopback indica que solo se escucha en la máquina local: se exige
	// entonces que el Host sea local (protección contra DNS rebinding).
	Loopback bool
	// Guard vigila el equipo: si se queda sin recursos, no se lanza nada
	// (GuardUpdate detiene lo que esté en marcha). Puede ser nil.
	Guard interface{ Status() guard.Status }
	// ExtraArgs se añaden a cada ejecución (las opciones del vigía de «ui»).
	ExtraArgs []string
	// Limits describe los límites del vigía, para mostrarlos.
	Limits []string
}

// Server es la interfaz web.
type Server struct {
	o          Options
	runs       *runs
	guardMu    sync.Mutex
	guardState string
	mux        *http.ServeMux
}

// New crea el servidor.
func New(o Options) (*Server, error) {
	if o.Exe == "" || o.Allowed == nil {
		return nil, errors.New("webui: faltan Exe o Allowed")
	}
	if o.Workdir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		o.Workdir = wd
	}
	s := &Server{o: o, runs: newRuns(o.Exe, o.Workdir, o.ExtraArgs), mux: http.NewServeMux()}
	static, _ := fs.Sub(staticFiles, "static")
	s.mux.Handle("GET /", withStaticHeaders(staticHandler(static)))
	s.mux.HandleFunc("GET /api/info", s.handleInfo)
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/interfaces", s.handleInterfaces)
	s.mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	s.mux.HandleFunc("PUT /api/settings", s.handlePutSettings)
	s.mux.HandleFunc("GET /api/files", s.handleFiles)
	s.mux.HandleFunc("GET /api/runs", s.handleRuns)
	s.mux.HandleFunc("POST /api/runs", s.handleStart)
	s.mux.HandleFunc("GET /api/runs/{id}/stream", s.handleStream)
	s.mux.HandleFunc("GET /api/runs/{id}/points", s.handlePoints)
	s.mux.HandleFunc("POST /api/runs/{id}/stop", s.handleStop)
	s.mux.HandleFunc("DELETE /api/runs/{id}", s.handleRemove)
	return s, nil
}

// ServeHTTP aplica las comprobaciones de acceso y atiende la petición.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.o.Loopback && !isLocalHost(r.Host) {
		http.Error(w, "host no permitido", http.StatusForbidden)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		// Una cabecera propia obliga al navegador a preguntar (CORS) antes de
		// que otra web pueda llamar a la API; como nunca se le responde, no puede.
		if r.Header.Get("X-GoSniffer") != "1" {
			writeErr(w, http.StatusForbidden, errors.New("falta la cabecera X-GoSniffer"))
			return
		}
		if s.o.Token != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.o.Token)) != 1 {
				writeErr(w, http.StatusUnauthorized, errors.New("clave de acceso no válida"))
				return
			}
		}
	}
	s.mux.ServeHTTP(w, r)
}

// Shutdown detiene todas las ejecuciones en marcha (cierre limpio de ficheros).
func (s *Server) Shutdown() { s.runs.stopAll() }

// GuardUpdate recibe cada medida del vigía. Si el equipo se queda sin
// recursos, detiene todo lo que se lanzó desde la interfaz; la interfaz sigue
// en marcha para que se vea el motivo.
func (s *Server) GuardUpdate(st guard.Status) {
	s.guardMu.Lock()
	was := s.guardState
	s.guardState = st.State
	s.guardMu.Unlock()
	if st.State == guard.Stop && was != guard.Stop {
		fmt.Fprintf(os.Stderr, "🛑 Protección del equipo: %s. Se detiene lo que estaba en marcha.\n", st.Reason)
		go s.runs.stopAll()
	}
}

// Health es el estado del equipo y de las ejecuciones.
type Health struct {
	guard.Status
	Running    int      `json:"running"`
	MaxRunning int      `json:"maxRunning"`
	Limits     []string `json:"limits,omitempty"`
}

func (s *Server) health() Health {
	h := Health{Status: guard.Status{State: guard.OK, MemPct: -1, CPUPct: -1}, Running: s.runs.running(), MaxRunning: maxRunning, Limits: s.o.Limits}
	if s.o.Guard != nil {
		h.Status = s.o.Guard.Status()
	}
	return h
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) { writeJSON(w, s.health()) }

func isLocalHost(hostport string) bool {
	h := hostport
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// staticHandler sirve la interfaz compilada. Sin ella (binario compilado sin
// «make web») la página explica cómo incluirla en lugar de listar ficheros.
func staticHandler(static fs.FS) http.Handler {
	files := http.FileServerFS(static)
	if _, err := fs.Stat(static, "index.html"); err == nil {
		return files
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			http.ServeFileFS(w, r, static, "fallback.html")
			return
		}
		files.ServeHTTP(w, r)
	})
}

func withStaticHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-cache")
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func (s *Server) handleInfo(w http.ResponseWriter, _ *http.Request) {
	host, _ := os.Hostname()
	writeJSON(w, map[string]any{
		"exe":      s.o.ExeName,
		"goos":     s.o.GOOS,
		"host":     host,
		"workdir":  s.o.Workdir,
		"settings": s.o.Settings,
		"sep":      string(filepath.Separator),
		"commands": s.o.Commands,
	})
}

func (s *Server) handleInterfaces(w http.ResponseWriter, _ *http.Request) {
	if s.o.Interfaces == nil {
		writeJSON(w, []Interface{})
		return
	}
	ifs, err := s.o.Interfaces()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if ifs == nil {
		ifs = []Interface{}
	}
	writeJSON(w, ifs)
}

// ---------------------------------------------------------------------------
// Ajustes: un documento JSON que la interfaz define y el servidor guarda tal
// cual (preajustes, valores por defecto, últimos formularios...).

const maxSettings = 1 << 20

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	b, err := os.ReadFile(s.o.Settings)
	if errors.Is(err, os.ErrNotExist) || len(bytes.TrimSpace(b)) == 0 {
		writeJSON(w, map[string]any{})
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if !json.Valid(b) {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("%s no es JSON válido: corríjalo o bórrelo", s.o.Settings))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxSettings+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if len(b) > maxSettings {
		writeErr(w, http.StatusRequestEntityTooLarge, errors.New("ajustes demasiado grandes"))
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("los ajustes deben ser un objeto JSON: %w", err))
		return
	}
	pretty, _ := json.MarshalIndent(obj, "", "  ")
	if err := writeFileAtomic(s.o.Settings, pretty); err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("no se pudieron guardar los ajustes: %w", err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeFileAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".settings-*.tmp")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp.Name())
		return errors.Join(werr, cerr)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// Ejecuciones

func (s *Server) handleRuns(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, s.runs.list())
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tool string   `json:"tool"`
		Args []string `json:"args"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.o.Allowed(req.Args); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if h := s.health(); h.State == guard.Stop {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("no se puede lanzar nada ahora: %s. Se podrá cuando el equipo se recupere", h.Reason))
		return
	}
	run, err := s.runs.start(req.Tool, req.Args)
	if errors.Is(err, errBusy) {
		writeErr(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("no se pudo lanzar %s: %w", s.o.ExeName, err))
		return
	}
	writeJSON(w, run.snapshot())
}

func (s *Server) runOr404(w http.ResponseWriter, r *http.Request) *run {
	run := s.runs.get(r.PathValue("id"))
	if run == nil {
		writeErr(w, http.StatusNotFound, errors.New("esa ejecución ya no existe (se conservan las 20 últimas)"))
	}
	return run
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if run := s.runOr404(w, r); run != nil {
		run.stop()
		writeJSON(w, run.snapshot())
	}
}

func (s *Server) handleRemove(w http.ResponseWriter, r *http.Request) {
	switch err := s.runs.remove(r.PathValue("id")); {
	case errors.Is(err, errNotFound):
		writeErr(w, http.StatusNotFound, err)
	case err != nil:
		writeErr(w, http.StatusConflict, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// handleStream envía la salida como JSON Lines: {"lines":[...]} por cada
// lote, {"ping":true} para mantener viva la conexión y {"end":RunInfo} al
// terminar. ?from=N reanuda desde la línea N.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	run := s.runOr404(w, r)
	if run == nil {
		return
	}
	from, _ := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	enc := json.NewEncoder(w)
	send := func(v any) bool {
		if err := enc.Encode(v); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		lines, skipped, notify, ended := run.since(from, 2000)
		if len(lines) > 0 || skipped > 0 {
			if !send(map[string]any{"lines": lines, "skipped": skipped}) {
				return
			}
			from += skipped + int64(len(lines))
			// Agrupar: con mucho tráfico, lotes cada 80 ms en vez de línea a línea.
			select {
			case <-r.Context().Done():
				return
			case <-time.After(80 * time.Millisecond):
			}
			continue
		}
		if ended {
			send(map[string]any{"end": run.snapshot()})
			return
		}
		select {
		case <-notify:
		case <-ping.C:
			if !send(map[string]bool{"ping": true}) {
				return
			}
		case <-r.Context().Done():
			return
		}
	}
}
