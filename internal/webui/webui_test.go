package webui

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"iec104sniffer/internal/guard"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// TestMain hace de proceso hijo cuando GOSNIFFER_TEST_HELPER está definido,
// para probar las ejecuciones sin depender del binario real.
func TestMain(m *testing.M) {
	if os.Getenv("GOSNIFFER_TEST_HELPER") == "1" {
		helper(os.Args[1:])
		return
	}
	os.Exit(m.Run())
}

func helper(args []string) {
	switch args[0] {
	case "echo":
		fmt.Println("frame 1")
		fmt.Fprintln(os.Stderr, "status line")
		fmt.Println("frame 2")
	case "wait": // como un comando lanzado con StopOnEOFEnv: termina al cerrarse stdin
		if os.Getenv(StopOnEOFEnv) != "1" {
			os.Exit(9)
		}
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		fmt.Println("closed cleanly")
	case "fail":
		fmt.Fprintln(os.Stderr, "Error: bad flag")
		os.Exit(2)
	case "guarded":
		fmt.Fprintln(os.Stderr, "🛑 Protección del equipo: memoria")
		os.Exit(guard.ExitCode)
	case "args":
		fmt.Println(strings.Join(args, " "))
	case "wide": // líneas largas: el límite de memoria corta antes que el de líneas
		w := bufio.NewWriter(os.Stdout)
		line := strings.Repeat("x", 2000)
		for range 8000 {
			fmt.Fprintln(w, line)
		}
		w.Flush()
	case "spam":
		w := bufio.NewWriter(os.Stdout)
		for i := range maxLines + maxLines/2 {
			fmt.Fprintf(w, "line %d\n", i)
		}
		w.Flush()
	}
	os.Exit(0)
}

func newTestServer(t *testing.T, mod func(*Options)) (*Server, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOSNIFFER_TEST_HELPER", "1")
	dir := t.TempDir()
	o := Options{
		Exe:      exe,
		ExeName:  "104Scan",
		Workdir:  dir,
		Settings: filepath.Join(dir, "cfg", "ui.json"),
		Allowed: func(a []string) error {
			if len(a) == 0 || a[0] == "ui" {
				return errors.New("no permitido")
			}
			return nil
		},
		GOOS:     "linux",
		Loopback: true,
	}
	if mod != nil {
		mod(&o)
	}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Shutdown)
	return s, dir
}

func do(t *testing.T, s *Server, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1:8104"+path, strings.NewReader(body))
	req.Header.Set("X-GoSniffer", "1")
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	if h, ok := hdr["Host"]; ok {
		req.Host = h
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func waitDone(t *testing.T, r *run) RunInfo {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(10 * time.Second):
		t.Fatal("la ejecución no terminó")
	}
	return r.snapshot()
}

func TestAccessChecks(t *testing.T) {
	s, _ := newTestServer(t, nil)
	if c := do(t, s, "GET", "/api/runs", "", map[string]string{"X-GoSniffer": ""}).Code; c != http.StatusForbidden {
		t.Errorf("sin cabecera: %d", c)
	}
	if c := do(t, s, "GET", "/api/runs", "", map[string]string{"Host": "evil.example:8104"}).Code; c != http.StatusForbidden {
		t.Errorf("host ajeno (DNS rebinding): %d", c)
	}
	for _, h := range []string{"localhost:8104", "127.0.0.1:8104", "[::1]:8104"} {
		if c := do(t, s, "GET", "/api/runs", "", map[string]string{"Host": h}).Code; c != http.StatusOK {
			t.Errorf("host %s: %d", h, c)
		}
	}
	if c := do(t, s, "GET", "/", "", map[string]string{"X-GoSniffer": ""}).Code; c != http.StatusOK {
		t.Errorf("la página no necesita cabecera: %d", c)
	}

	tok, _ := newTestServer(t, func(o *Options) { o.Token = "s3cret"; o.Loopback = false })
	if c := do(t, tok, "GET", "/api/runs", "", map[string]string{"Host": "10.0.0.1:8104"}).Code; c != http.StatusUnauthorized {
		t.Errorf("sin clave: %d", c)
	}
	if c := do(t, tok, "GET", "/api/runs", "", map[string]string{"Host": "10.0.0.1:8104", "Authorization": "Bearer s3cret"}).Code; c != http.StatusOK {
		t.Errorf("con clave: %d", c)
	}
}

func TestStaticFallback(t *testing.T) {
	built := fstest.MapFS{"index.html": {Data: []byte("app")}, "fallback.html": {Data: []byte("sin compilar")}}
	bare := fstest.MapFS{"fallback.html": {Data: []byte("sin compilar")}, "favicon.svg": {Data: []byte("<svg/>")}}
	for _, c := range []struct {
		fs         fstest.MapFS
		path, want string
	}{
		{built, "/", "app"},
		{bare, "/", "sin compilar"},
		{bare, "/favicon.svg", "<svg/>"},
	} {
		rec := httptest.NewRecorder()
		staticHandler(c.fs).ServeHTTP(rec, httptest.NewRequest("GET", c.path, nil))
		if rec.Code != http.StatusOK || rec.Body.String() != c.want {
			t.Errorf("%s: %d %q, quiero %q", c.path, rec.Code, rec.Body, c.want)
		}
	}
}

func TestStartRejectsDisallowed(t *testing.T) {
	s, _ := newTestServer(t, nil)
	rec := do(t, s, "POST", "/api/runs", `{"tool":"x","args":["ui"]}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}

func TestRunOutputAndStream(t *testing.T) {
	s, _ := newTestServer(t, nil)
	rec := do(t, s, "POST", "/api/runs", `{"tool":"iec104","args":["echo"]}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	var info RunInfo
	_ = json.Unmarshal(rec.Body.Bytes(), &info)
	if info.Tool != "iec104" || info.State != StateRunning {
		t.Fatalf("info %+v", info)
	}
	got := waitDone(t, s.runs.get(info.ID))
	if got.State != StateDone || got.Lines != 3 {
		t.Fatalf("final %+v", got)
	}

	// El flujo entrega todas las líneas y termina con el estado final.
	stream := do(t, s, "GET", "/api/runs/"+info.ID+"/stream?from=0", "", nil)
	var lines []Line
	var end *RunInfo
	for _, l := range strings.Split(strings.TrimSpace(stream.Body.String()), "\n") {
		var msg struct {
			Lines []Line
			End   *RunInfo
		}
		if err := json.Unmarshal([]byte(l), &msg); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		lines = append(lines, msg.Lines...)
		if msg.End != nil {
			end = msg.End
		}
	}
	if len(lines) != 3 || end == nil || end.State != StateDone {
		t.Fatalf("lines %+v end %+v", lines, end)
	}
	var errLine Line
	for _, l := range lines {
		if l.Err {
			errLine = l
		}
	}
	if errLine.Text != "status line" {
		t.Errorf("stderr no marcado: %+v", lines)
	}

	// Reanudar desde la línea 2 solo trae la última.
	stream = do(t, s, "GET", "/api/runs/"+info.ID+"/stream?from=2", "", nil)
	if strings.Count(stream.Body.String(), `"n":`) != 1 {
		t.Errorf("from=2: %s", stream.Body)
	}

	if c := do(t, s, "DELETE", "/api/runs/"+info.ID, "", nil).Code; c != http.StatusNoContent {
		t.Errorf("delete: %d", c)
	}
	if c := do(t, s, "GET", "/api/runs/"+info.ID+"/stream", "", nil).Code; c != http.StatusNotFound {
		t.Errorf("tras borrar: %d", c)
	}
}

func TestStopClosesStdin(t *testing.T) {
	s, _ := newTestServer(t, nil)
	r, err := s.runs.start("record", []string{"wait"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		lines, _, _, _ := r.since(0, 10)
		if len(lines) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("el proceso no arrancó")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := s.runs.remove(r.info.ID); err == nil {
		t.Error("no se debe poder quitar una ejecución en marcha")
	}
	if c := do(t, s, "POST", "/api/runs/"+r.info.ID+"/stop", "", nil).Code; c != http.StatusOK {
		t.Fatalf("stop: %d", c)
	}
	got := waitDone(t, r)
	if got.State != StateStopped || got.Exit != 0 {
		t.Fatalf("final %+v", got)
	}
	lines, _, _, _ := r.since(0, 10)
	if len(lines) != 2 || lines[1].Text != "closed cleanly" {
		t.Errorf("el hijo no terminó limpiamente: %+v", lines)
	}
}

func TestRunFailure(t *testing.T) {
	s, _ := newTestServer(t, nil)
	r, err := s.runs.start("modbus", []string{"fail"})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitDone(t, r); got.State != StateFailed || got.Exit != 2 {
		t.Fatalf("final %+v", got)
	}
	r, _ = s.runs.start("modbus", []string{"guarded"})
	if got := waitDone(t, r); got.State != StateGuarded {
		t.Fatalf("detenida por el vigía: %+v", got)
	}
}

func TestExtraArgsAndRunningLimit(t *testing.T) {
	s, _ := newTestServer(t, func(o *Options) { o.ExtraArgs = []string{"--max-mem=512MB"} })
	r, err := s.runs.start("iec104", []string{"args", "x"})
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, r)
	if lines, _, _, _ := r.since(0, 5); len(lines) != 1 || lines[0].Text != "args x --max-mem=512MB" {
		t.Errorf("opciones del vigía: %+v", lines)
	}
	if got := r.snapshot().Args; strings.Join(got, " ") != "args x" {
		t.Errorf("la línea que se muestra no lleva las opciones añadidas: %v", got)
	}
	var waiting []*run
	for range maxRunning {
		w, err := s.runs.start("iec104", []string{"wait"})
		if err != nil {
			t.Fatal(err)
		}
		waiting = append(waiting, w)
	}
	rec := do(t, s, "POST", "/api/runs", `{"tool":"iec104","args":["echo"]}`, nil)
	if rec.Code != http.StatusConflict {
		t.Errorf("más de %d a la vez: %d %s", maxRunning, rec.Code, rec.Body)
	}
	for _, w := range waiting {
		w.stop()
		waitDone(t, w)
	}
}

func TestByteCap(t *testing.T) {
	s, _ := newTestServer(t, nil)
	r, _ := s.runs.start("iec104", []string{"wide"})
	got := waitDone(t, r)
	if got.Dropped == 0 || r.bytes > maxBytes {
		t.Fatalf("sin recortar por memoria: dropped %d bytes %d", got.Dropped, r.bytes)
	}
}

type fixedGuard struct{ s guard.Status }

func (f *fixedGuard) Status() guard.Status { return f.s }

func TestGuardBlocksStarts(t *testing.T) {
	g := &fixedGuard{guard.Status{State: guard.OK}}
	s, _ := newTestServer(t, func(o *Options) { o.Guard = g })
	w, _ := s.runs.start("iec104", []string{"wait"})

	g.s = guard.Status{State: guard.Stop, Reason: "memoria libre del equipo 200 MB (mínimo 10%)"}
	s.GuardUpdate(g.s)
	if got := waitDone(t, w); got.State != StateStopped {
		t.Errorf("lo que estaba en marcha se detiene: %+v", got)
	}
	rec := do(t, s, "POST", "/api/runs", `{"tool":"iec104","args":["echo"]}`, nil)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "200 MB") {
		t.Errorf("no se lanza nada: %d %s", rec.Code, rec.Body)
	}
	var h Health
	if err := json.Unmarshal(do(t, s, "GET", "/api/health", "", nil).Body.Bytes(), &h); err != nil || h.State != guard.Stop || h.MaxRunning != maxRunning {
		t.Errorf("health %+v %v", h, err)
	}

	g.s = guard.Status{State: guard.OK}
	s.GuardUpdate(g.s)
	if rec := do(t, s, "POST", "/api/runs", `{"tool":"iec104","args":["echo"]}`, nil); rec.Code != http.StatusOK {
		t.Errorf("se recupera: %d %s", rec.Code, rec.Body)
	}
}

func TestRingBufferReportsSkipped(t *testing.T) {
	s, _ := newTestServer(t, nil)
	r, err := s.runs.start("iec104", []string{"spam"})
	if err != nil {
		t.Fatal(err)
	}
	got := waitDone(t, r)
	if got.Lines != int64(maxLines+maxLines/2) {
		t.Fatalf("lines %d", got.Lines)
	}
	lines, skipped, _, ended := r.since(0, 5)
	if !ended || skipped == 0 || lines[0].N != skipped || lines[0].Text != fmt.Sprintf("line %d", skipped) {
		t.Fatalf("skipped %d first %+v", skipped, lines[0])
	}
	if int64(len(r.lines)) > maxLines+maxLines/4 {
		t.Errorf("búfer sin recortar: %d", len(r.lines))
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	s, _ := newTestServer(t, nil)
	if b := do(t, s, "GET", "/api/settings", "", nil).Body.String(); strings.TrimSpace(b) != "{}" {
		t.Errorf("sin fichero: %q", b)
	}
	if c := do(t, s, "PUT", "/api/settings", `[1,2]`, nil).Code; c != http.StatusBadRequest {
		t.Errorf("no objeto: %d", c)
	}
	if c := do(t, s, "PUT", "/api/settings", `{"defaults":{"iface":"Ethernet 2"}}`, nil).Code; c != http.StatusNoContent {
		t.Fatalf("put: %d", c)
	}
	var got map[string]map[string]string
	_ = json.Unmarshal(do(t, s, "GET", "/api/settings", "", nil).Body.Bytes(), &got)
	if got["defaults"]["iface"] != "Ethernet 2" {
		t.Errorf("got %v", got)
	}
	if err := os.WriteFile(s.o.Settings, []byte("{roto"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := do(t, s, "GET", "/api/settings", "", nil).Code; c != http.StatusInternalServerError {
		t.Errorf("JSON roto: %d", c)
	}
}

func TestFilesListing(t *testing.T) {
	s, dir := newTestServer(t, nil)
	_ = os.Mkdir(filepath.Join(dir, "pcap"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "b.pcap"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "A.csv"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".hidden"), []byte("x"), 0o644)
	rec := do(t, s, "GET", "/api/files", "", nil)
	var res struct {
		Dir     string
		Entries []fileEntry
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	var names []string
	for _, e := range res.Entries {
		names = append(names, e.Name)
	}
	// Carpetas primero, sin distinguir mayúsculas, sin ficheros ocultos.
	if res.Dir != dir || strings.Join(names, ",") != "pcap,A.csv,b.pcap" {
		t.Errorf("dir %s entries %v", res.Dir, names)
	}
	if c := do(t, s, "GET", "/api/files?dir=no-existe", "", nil).Code; c != http.StatusBadRequest {
		t.Errorf("no existe: %d", c)
	}
}

func TestPoints(t *testing.T) {
	s, dir := newTestServer(t, nil)
	csv := "protocol,address,name,value\niec104,1001,Busbar 1 voltage,231\n"
	_ = os.WriteFile(filepath.Join(dir, "points.csv"), []byte(csv), 0o644)
	r, err := s.runs.start("iec104", []string{"echo", "--points-out", "points.csv"})
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, r)
	rec := do(t, s, "GET", "/api/runs/"+r.info.ID+"/points", "", nil)
	var res struct {
		Header []string
		Rows   [][]string
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != http.StatusOK || len(res.Header) != 4 || len(res.Rows) != 1 || res.Rows[0][2] != "Busbar 1 voltage" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}

	r2, _ := s.runs.start("iec104", []string{"echo"})
	waitDone(t, r2)
	if c := do(t, s, "GET", "/api/runs/"+r2.info.ID+"/points", "", nil).Code; c != http.StatusNotFound {
		t.Errorf("sin --points-out: %d", c)
	}
}

func TestFlagValue(t *testing.T) {
	args := []string{"sniff", "iec104", "--points-out", "a.csv", "--json=v.jsonl", "--", "--read", "x"}
	if flagValue(args, "points-out") != "a.csv" || flagValue(args, "json") != "v.jsonl" || flagValue(args, "read") != "" {
		t.Error("flagValue")
	}
}

func TestIsLocalHost(t *testing.T) {
	for h, want := range map[string]bool{
		"localhost:1": true, "LOCALHOST": true, "127.0.0.1:8104": true, "127.5.5.5": true, "[::1]:80": true,
		"10.0.0.1:8104": false, "evil.com": false, "localhost.evil.com:80": false,
	} {
		if isLocalHost(h) != want {
			t.Errorf("%s: want %v", h, want)
		}
	}
}
