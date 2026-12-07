package capture_test

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/iec104"
	"iec104sniffer/internal/modbus"
	"iec104sniffer/internal/process"
	"iec104sniffer/internal/rotate"
	"iec104sniffer/internal/testutil/pcapbuild"
)

const signalsCSV = `protocol,station,space,address,name,unit,scale,offset,datatype,order
iec104,1,,7,Feeder current,A,1,0,,
iec104,1,,45,Breaker Q1 close,,,,,
modbus,1,hr,100,Tank level,m,1,0,f32,cdab
modbus,1,hr,102,Flow,m3/h,0.1,0,,
modbus,1,co,11,Pump 2 run,,,,,
`

func newStore(t *testing.T, dir string) *process.Store {
	t.Helper()
	sigs, err := process.ParseSignals(strings.NewReader(signalsCSV))
	must(t, err)
	st, err := process.NewStore(process.Options{
		Signals:    sigs,
		JSON:       &rotate.Options{Dir: dir, Prefix: "values", Ext: ".jsonl"},
		PointsPath: filepath.Join(dir, "points.csv"),
	})
	must(t, err)
	return st
}

func readJSONL(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	must(t, err)
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		must(t, json.Unmarshal(sc.Bytes(), &m))
		out = append(out, m)
	}
	return out
}

func readPoints(t *testing.T, path string) []map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	must(t, err)
	var out []map[string]string
	for _, r := range rows[1:] {
		m := map[string]string{}
		for i, h := range rows[0] {
			m[h] = r[i]
		}
		out = append(out, m)
	}
	return out
}

// Todos los valores se registran aunque los filtros de visualización oculten
// la trama, y los nombres del mapa aparecen en la salida.
func TestIEC104ProcessValues(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	c := w.NewConn("10.0.0.1:50000", "10.0.0.2:2404")
	must(t, c.FromServer(spontFloat(0, 0, 7)))
	must(t, c.FromServer(spontFloat(1, 0, 8)))
	must(t, c.FromClient([]byte{0x68, 14, 0, 0, 4, 0, 45, 1, 6, 0, 1, 0, 45, 0, 0, 0x01})) // C_SC_NA_1 ON
	dir := t.TempDir()
	st := newStore(t, dir)
	points, _ := iec104.ParseTypeFilter("analog")
	_, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{2404}},
		func(w io.Writer) capture.Protocol {
			return iec104.NewDecoder(iec104.Options{Compact: true, Out: w, Store: st, Types: points})
		})
	must(t, st.Close())
	contains(t, out, "IOA 7 ", "→ Feeder current = 1 A")
	if strings.Contains(out, "#3 ") {
		t.Errorf("command should be hidden by the display filter:\n%s", out)
	}
	vals := readJSONL(t, filepath.Join(dir, "values.jsonl"))
	if len(vals) != 3 {
		t.Fatalf("%d values recorded, want 3 (display filters must not apply)", len(vals))
	}
	v := vals[0]
	if v["device"] != "10.0.0.2" || v["station"] != 1.0 || v["addr"] != 7.0 || v["type"] != "M_ME_NC_1" ||
		v["value"] != 1.0 || v["quality"] != "good" || v["cause"] != "spont" || v["name"] != "Feeder current" || v["frame"] != 1.0 {
		t.Errorf("value = %v", v)
	}
	if c := vals[2]; c["command"] != true || c["name"] != "Breaker Q1 close" || c["text"] != "ON (1)" || c["cause"] != "act" {
		t.Errorf("command = %v", c)
	}
	pts := readPoints(t, filepath.Join(dir, "points.csv"))
	if len(pts) != 3 || pts[0]["address"] != "7" || pts[2]["last_command"] != "ON (1)" {
		t.Errorf("points = %v", pts)
	}
}

func mbap(tid uint16, pdu ...byte) []byte {
	return append([]byte{byte(tid >> 8), byte(tid), 0, 0, 0, byte(1 + len(pdu)), 1}, pdu...)
}

func TestModbusProcessValuesWithSignalMap(t *testing.T) {
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	must(t, err)
	c := w.NewConn("192.168.1.10:41000", "192.168.1.20:502")
	// FC03 100..102: float32 CDAB 12.5 en 100-101 y 250 (×0.1) en 102
	must(t, c.FromClient(mbap(1, 3, 0, 100, 0, 3)))
	must(t, c.FromServer(mbap(1, 3, 6, 0x00, 0x00, 0x41, 0x48, 0x00, 0xFA)))
	// FC05 escribe la bobina 11
	must(t, c.FromClient(mbap(2, 5, 0, 11, 0xFF, 0)))
	// Respuesta sin petición vista: dirección desconocida, sin valores
	must(t, c.FromServer(mbap(9, 3, 2, 0, 1)))
	dir := t.TempDir()
	st := newStore(t, dir)
	_, out := run(t, buf.Bytes(), capture.Config{Ports: []uint16{502}},
		func(w io.Writer) capture.Protocol {
			return modbus.NewDecoder(modbus.Options{Compact: true, Out: w, Store: st})
		})
	must(t, st.Close())
	contains(t, out, "[100-101]     Tank level = 12.5 m", "[102]         Flow = 25 m3/h", "[11]          Pump 2 run = 1")
	vals := readJSONL(t, filepath.Join(dir, "values.jsonl"))
	if len(vals) != 3 {
		t.Fatalf("%d values, want 3: %v", len(vals), vals)
	}
	if v := vals[0]; v["space"] != "hr" || v["addr"] != 100.0 || v["value"] != 12.5 || v["kind"] != "holding" || v["cause"] != "read" {
		t.Errorf("tank = %v", v)
	}
	if v := vals[1]; v["value"] != 250.0 || v["eng"] != 25.0 || v["unit"] != "m3/h" {
		t.Errorf("flow = %v", v)
	}
	if v := vals[2]; v["space"] != "co" || v["command"] != true || v["cause"] != "write" || v["text"] != "ON (0xFF00)" {
		t.Errorf("coil write = %v", v)
	}
}
