package webui

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	maxEntries   = 3000
	maxPointRows = 10000
)

type fileEntry struct {
	Name string    `json:"name"`
	Dir  bool      `json:"dir"`
	Size int64     `json:"size"`
	Mod  time.Time `json:"mod"`
}

// handleFiles lista un directorio del equipo para el selector de ficheros
// (las rutas de --read, --signals, --out... son del equipo que captura, no
// del navegador). ?dir= vacío abre el directorio de trabajo.
func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	dir := strings.TrimSpace(r.URL.Query().Get("dir"))
	if dir == "" {
		dir = s.o.Workdir
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(s.o.Workdir, dir)
	}
	dir = filepath.Clean(dir)
	des, err := os.ReadDir(dir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("no se pudo abrir %s: %w", dir, unwrapPathErr(err)))
		return
	}
	entries := make([]fileEntry, 0, len(des))
	for _, de := range des {
		name := de.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		isDir := info.IsDir()
		if info.Mode()&os.ModeSymlink != 0 {
			if st, err := os.Stat(filepath.Join(dir, name)); err == nil {
				isDir = st.IsDir()
			}
		}
		entries = append(entries, fileEntry{Name: name, Dir: isDir, Size: info.Size(), Mod: info.ModTime()})
		if len(entries) >= maxEntries {
			break
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Dir != entries[j].Dir {
			return entries[i].Dir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	parent := filepath.Dir(dir)
	if parent == dir {
		parent = ""
	}
	writeJSON(w, map[string]any{"dir": dir, "parent": parent, "roots": roots(), "entries": entries})
}

func unwrapPathErr(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// roots son los puntos de partida del selector: las unidades en Windows.
func roots() []string {
	if runtime.GOOS != "windows" {
		return []string{"/"}
	}
	var out []string
	for c := 'C'; c <= 'Z'; c++ {
		d := string(c) + `:\`
		if _, err := os.Stat(d); err == nil {
			out = append(out, d)
		}
	}
	return out
}

// flagValue devuelve el valor de --name en args ("--name v" o "--name=v").
func flagValue(args []string, name string) string {
	long := "--" + name
	for i, a := range args {
		if a == "--" {
			break
		}
		if a == long && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, long+"="); ok {
			return v
		}
	}
	return ""
}

// handlePoints lee la tabla de puntos (--points-out) de una ejecución.
func (s *Server) handlePoints(w http.ResponseWriter, r *http.Request) {
	run := s.runOr404(w, r)
	if run == nil {
		return
	}
	path := flagValue(run.snapshot().Args, "points-out")
	if path == "" {
		writeErr(w, http.StatusNotFound, errors.New("esta ejecución no escribe tabla de puntos (--points-out)"))
		return
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(s.o.Workdir, path)
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		writeErr(w, http.StatusNotFound, fmt.Errorf("%s todavía no existe: se escribe según --points-every y al terminar", path))
		return
	}
	if err != nil {
		writeErr(w, http.StatusConflict, fmt.Errorf("no se pudo leer %s (¿abierto en Excel?): %w", path, unwrapPathErr(err)))
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	cr := csv.NewReader(f)
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusConflict, fmt.Errorf("%s: %w", path, err))
		return
	}
	rows := [][]string{}
	truncated := false
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// La tabla se reescribe entera: una lectura a medias se repite luego.
			break
		}
		if len(rows) >= maxPointRows {
			truncated = true
			break
		}
		rows = append(rows, rec)
	}
	var mod time.Time
	if st != nil {
		mod = st.ModTime()
	}
	writeJSON(w, map[string]any{"path": path, "mod": mod, "header": header, "rows": rows, "truncated": truncated})
}
