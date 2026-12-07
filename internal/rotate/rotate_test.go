package rotate

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

func write(t *testing.T, r *File, at time.Time, s string) bool {
	t.Helper()
	w, isNew, err := r.Next(at, len(s))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	return isNew
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func TestRotateBySize(t *testing.T) {
	dir := t.TempDir()
	r, err := New(Options{Dir: dir, Prefix: "cap", Ext: ".bin", MaxSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if !write(t, r, t0, "123456") {
		t.Fatal("first record must open a file")
	}
	if write(t, r, t0.Add(time.Second), "1234") {
		t.Fatal("10 bytes fit in one file")
	}
	if !write(t, r, t0.Add(2*time.Second), "x") {
		t.Fatal("11th byte must rotate")
	}
	must(t, r.Close())
	got := names(t, dir)
	want := []string{"cap-20261205T100000Z.bin", "cap-20261205T100002Z.bin"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("files = %v, want %v", got, want)
	}
	b, _ := os.ReadFile(filepath.Join(dir, want[0]))
	if string(b) != "1234561234" {
		t.Fatalf("first file = %q", b)
	}
}

func TestRotateByTimeAligned(t *testing.T) {
	dir := t.TempDir()
	r, _ := New(Options{Dir: dir, Prefix: "cap", Ext: ".bin", Every: time.Hour})
	write(t, r, t0.Add(59*time.Minute), "a") // 10:59
	if write(t, r, t0.Add(59*time.Minute+30*time.Second), "b") {
		t.Fatal("same hour must not rotate")
	}
	if !write(t, r, t0.Add(61*time.Minute), "c") { // 11:01 → frontera de las 11:00
		t.Fatal("crossing the hour boundary must rotate")
	}
	must(t, r.Close())
	if n := len(names(t, dir)); n != 2 {
		t.Fatalf("got %d files", n)
	}
}

func TestSameSecondNamesDoNotCollide(t *testing.T) {
	dir := t.TempDir()
	r, _ := New(Options{Dir: dir, Prefix: "cap", Ext: ".bin", MaxSize: 1})
	write(t, r, t0, "a")
	write(t, r, t0, "b")
	write(t, r, t0, "c")
	must(t, r.Close())
	got := names(t, dir)
	if len(got) != 3 || got[0] != "cap-20261205T100000Z.bin" || got[1] != "cap-20261205T100000Z_001.bin" {
		t.Fatalf("files = %v", got)
	}
}

func TestRetentionMaxFilesAndBytes(t *testing.T) {
	dir := t.TempDir()
	r, _ := New(Options{Dir: dir, Prefix: "cap", Ext: ".bin", MaxSize: 4, MaxFiles: 2})
	for i := range 5 {
		write(t, r, t0.Add(time.Duration(i)*time.Second), "data")
	}
	must(t, r.Close())
	got := names(t, dir)
	if len(got) != 2 || got[1] != "cap-20261205T100004Z.bin" || r.Removed != 3 {
		t.Fatalf("files = %v removed=%d", got, r.Removed)
	}

	dir2 := t.TempDir()
	r2, _ := New(Options{Dir: dir2, Prefix: "cap", Ext: ".bin", MaxSize: 4, MaxBytes: 9})
	for i := range 4 {
		write(t, r2, t0.Add(time.Duration(i)*time.Second), "data")
	}
	must(t, r2.Close())
	// Al abrir el 4º fichero hay 3×4 = 12 bytes > 9: se borra el más antiguo.
	if got := names(t, dir2); len(got) != 3 || got[0] != "cap-20261205T100001Z.bin" {
		t.Fatalf("files = %v", got)
	}
}

func TestRetentionByAgeKeepsOtherFiles(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "cap-20261101T000000Z.bin")
	other := filepath.Join(dir, "notes.txt")
	must(t, os.WriteFile(old, []byte("x"), 0o644))
	must(t, os.WriteFile(other, []byte("x"), 0o644))
	must(t, os.Chtimes(old, t0.Add(-30*24*time.Hour), t0.Add(-30*24*time.Hour)))
	r, _ := New(Options{Dir: dir, Prefix: "cap", Ext: ".bin", Every: time.Hour, KeepAge: 7 * 24 * time.Hour,
		Now: func() time.Time { return t0 }})
	write(t, r, t0, "a")
	must(t, r.Close())
	got := names(t, dir)
	if len(got) != 2 || got[0] != "cap-20261205T100000Z.bin" || got[1] != "notes.txt" {
		t.Fatalf("files = %v", got)
	}
}

func TestAppendWithoutRotation(t *testing.T) {
	dir := t.TempDir()
	for range 2 {
		r, _ := New(Options{Dir: dir, Prefix: "values", Ext: ".jsonl"})
		write(t, r, t0, "line\n")
		must(t, r.Close())
	}
	b, _ := os.ReadFile(filepath.Join(dir, "values.jsonl"))
	if string(b) != "line\nline\n" {
		t.Fatalf("content = %q", b)
	}
}

func TestParse(t *testing.T) {
	for in, want := range map[string]int64{"": 0, "512": 512, "1KB": 1024, "100MB": 100 << 20, "2g": 2 << 30, "1.5K": 1536} {
		got, err := ParseSize(in)
		if err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := ParseSize("big"); err == nil {
		t.Error("ParseSize(big) must fail")
	}
	for in, want := range map[string]time.Duration{"": 0, "90m": 90 * time.Minute, "7d": 7 * 24 * time.Hour, "2w": 14 * 24 * time.Hour} {
		got, err := ParseAge(in)
		if err != nil || got != want {
			t.Errorf("ParseAge(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := ParseAge("soon"); err == nil {
		t.Error("ParseAge(soon) must fail")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
