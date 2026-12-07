package process

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"iec104sniffer/internal/rotate"
)

const sampleMap = `# señales de prueba
protocol,device,station,space,address,name,unit,scale,offset,datatype,order
iec104,,1,,1001,Busbar voltage,kV,1,0,,
iec104,10.0.0.9,1,,1001,Other RTU voltage,kV,,,,
iec104,*,,,2000,Breaker Q1,,,,,
modbus,,1,hr,100,Tank level,m,0.1,0,f32,cdab
modbus,,1,co,10,Pump run,,,,,
`

func TestParseSignalsAndLookup(t *testing.T) {
	s, err := ParseSignals(strings.NewReader(sampleMap))
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 5 {
		t.Fatalf("Len = %d", s.Len())
	}
	if sig := s.Lookup(IEC104, "10.0.0.1", 1, "", 1001); sig == nil || sig.Name != "Busbar voltage" {
		t.Fatalf("generic lookup = %+v", sig)
	}
	if sig := s.Lookup(IEC104, "10.0.0.9", 1, "", 1001); sig == nil || sig.Name != "Other RTU voltage" {
		t.Fatalf("device-specific lookup = %+v", sig)
	}
	if sig := s.Lookup(IEC104, "10.0.0.1", 7, "", 2000); sig == nil || sig.Name != "Breaker Q1" {
		t.Fatalf("wildcard station lookup = %+v", sig)
	}
	if sig := s.Lookup(Modbus, "x", 1, Holding, 100); sig == nil || sig.Words() != 2 || sig.Order != "cdab" || sig.Scale != 0.1 {
		t.Fatalf("modbus lookup = %+v", sig)
	}
	if s.Lookup(Modbus, "x", 1, InputRegs, 100) != nil {
		t.Fatal("space must be part of the key")
	}
}

func TestParseSignalsErrors(t *testing.T) {
	for name, in := range map[string]string{
		"missing column": "protocol,address\niec104,1\n",
		"bad protocol":   "protocol,station,address\ndnp3,1,1\n",
		"bad address":    "protocol,station,address\niec104,1,x\n",
		"bad space":      "protocol,station,address,space\nmodbus,1,1,zz\n",
		"bad datatype":   "protocol,station,address,datatype\nmodbus,1,1,f64\n",
		"coil datatype":  "protocol,station,address,space,datatype\nmodbus,1,1,co,f32\n",
		"duplicate":      "protocol,station,address\niec104,1,1\niec104,1,1\n",
	} {
		if _, err := ParseSignals(strings.NewReader(in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := ParseSignals(strings.NewReader("protocol,station,address\niec104,1,1\niec104,1,1\n")); err == nil || !strings.Contains(err.Error(), "línea 3") {
		t.Errorf("error must carry the line number: %v", err)
	}
}

func TestStoreJSONAndPoints(t *testing.T) {
	sigs, _ := ParseSignals(strings.NewReader(sampleMap))
	dir := t.TempDir()
	st, err := NewStore(Options{
		Signals:    sigs,
		JSON:       &rotate.Options{Dir: dir, Prefix: "values", Ext: ".jsonl"},
		PointsPath: filepath.Join(dir, "points.csv"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	mk := func(sec int, num float64, cause string) Value {
		return Value{Time: t0.Add(time.Duration(sec) * time.Second), Proto: IEC104, Device: "10.0.0.1", Station: 1,
			Addr: 1001, Type: "M_ME_NC_1", Kind: "analog", Cause: cause, Num: num, HasNum: true,
			Text: FormatNum(num), Quality: "good"}
	}
	vs := []Value{mk(0, 230, "inrogen"), mk(1, 231, "spont"), mk(2, 231, "spont"), mk(3, math.NaN(), "spont")}
	cmd := Value{Time: t0.Add(4 * time.Second), Proto: IEC104, Device: "10.0.0.1", Station: 1, Addr: 2000,
		Type: "C_SC_NA_1", Kind: "control", Cause: "actcon", Negative: true, Command: true, Num: 1, HasNum: true, Text: "ON (1)"}
	vs = append(vs, cmd)
	st.Annotate(vs)
	st.Record(vs)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	f, _ := os.Open(filepath.Join(dir, "values.jsonl"))
	defer f.Close()
	var lines []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("bad JSON line %q: %v", sc.Text(), err)
		}
		lines = append(lines, m)
	}
	if len(lines) != 5 {
		t.Fatalf("%d JSON lines", len(lines))
	}
	if lines[0]["name"] != "Busbar voltage" || lines[0]["eng"] != 230.0 || lines[0]["t"] != "2026-12-05T10:00:00Z" {
		t.Errorf("first line = %v", lines[0])
	}
	if _, ok := lines[3]["value"]; ok || lines[3]["text"] != "NaN" {
		t.Errorf("NaN must not be written as a number: %v", lines[3])
	}

	b, _ := os.ReadFile(filepath.Join(dir, "points.csv"))
	rows, err := csv.NewReader(strings.NewReader(string(b))).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("points.csv: %v\n%s", err, b)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	r := rows[1] // IOA 1001
	if r[col["name"]] != "Busbar voltage" || r[col["updates"]] != "4" || r[col["changes"]] != "2" ||
		r[col["min"]] != "230" || r[col["max"]] != "231" || r[col["causes"]] != "inrogen:1 spont:3" {
		t.Errorf("point 1001 = %v", r)
	}
	c := rows[2] // IOA 2000
	if c[col["name"]] != "Breaker Q1" || c[col["commands"]] != "1" || c[col["last_command"]] != "ON (1)" ||
		c[col["last_command_cause"]] != "actcon NEG" || c[col["updates"]] != "0" {
		t.Errorf("point 2000 = %v", c)
	}
}

func TestNilStoreIsSafe(t *testing.T) {
	var s *Store
	vs := []Value{{Proto: IEC104}}
	s.Annotate(vs)
	s.Record(vs)
	s.Flush()
	if s.Signal(IEC104, "", 1, "", 1) != nil || s.Close() != nil {
		t.Fatal("nil store must do nothing")
	}
}

// Si la tabla de puntos no se puede reescribir (en Windows, abierta en
// Excel), el registro JSON sigue y la tabla se reintenta.
func TestPointsFailureDoesNotStopJSON(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "points.csv")
	if err := os.Mkdir(blocked, 0o755); err != nil { // un directorio impide el rename
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked, "x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	st, err := NewStore(Options{
		JSON:        &rotate.Options{Dir: dir, Prefix: "values", Ext: ".jsonl"},
		PointsPath:  blocked,
		PointsEvery: time.Nanosecond,
		Log:         &log,
	})
	if err != nil {
		t.Fatal(err)
	}
	v := Value{Time: time.Now(), Proto: IEC104, Addr: 1, Num: 1, HasNum: true, Text: "1"}
	st.Record([]Value{v})
	time.Sleep(time.Millisecond)
	st.Record([]Value{v})
	if err := st.Close(); err == nil || !strings.Contains(err.Error(), "tabla de puntos") {
		t.Fatalf("Close() = %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "values.jsonl"))
	if n := strings.Count(string(b), "\n"); n != 2 {
		t.Fatalf("JSON lines = %d, want 2", n)
	}
	if strings.Count(log.String(), "no se pudo actualizar") != 1 {
		t.Errorf("warning must be printed once: %q", log.String())
	}
	if _, err := os.Stat(blocked + ".tmp"); !os.IsNotExist(err) {
		t.Error("temporary file left behind")
	}
}
