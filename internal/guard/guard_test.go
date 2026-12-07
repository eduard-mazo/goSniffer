package guard

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type fake struct {
	total, avail        uint64
	idle, cpuTotal      uint64
	diskTotal, diskFree uint64
	selfMem             uint64
}

func (f *fake) memory() (uint64, uint64, error)     { return f.total, f.avail, nil }
func (f *fake) cpuTimes() (uint64, uint64, error)   { return f.idle, f.cpuTotal, nil }
func (f *fake) disk(string) (uint64, uint64, error) { return f.diskTotal, f.diskFree, nil }
func (f *fake) self() uint64                        { return f.selfMem }

// tick avanza la CPU 100 unidades con el porcentaje de uso dado.
func (f *fake) tick(busy uint64) {
	f.cpuTotal += 100
	f.idle += 100 - busy
}

const gb = 1 << 30

func healthy() *fake {
	return &fake{total: 16 * gb, avail: 8 * gb, diskTotal: 100 * gb, diskFree: 50 * gb, selfMem: 100 << 20}
}

func TestParseAmount(t *testing.T) {
	for in, want := range map[string]Amount{"10%": {Pct: 10}, "512MB": {Bytes: 512 << 20}, "0": {}, "": {}} {
		got, err := ParseAmount(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}
	for _, bad := range []string{"100%", "-1%", "x"} {
		if _, err := ParseAmount(bad); err == nil {
			t.Errorf("%q debería fallar", bad)
		}
	}
}

func TestHealthy(t *testing.T) {
	f := healthy()
	g := newWith(Limits{MinFreeMem: Amount{Pct: 10}, MaxSelfMem: gb, MaxCPU: 90, MinFreeDisk: Amount{Pct: 5}, Paths: []string{"."}}, f)
	f.tick(20)
	s := g.Sample()
	if s.State != OK || s.MemPct != 50 || s.CPUPct != 20 || len(s.Disks) != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestMemoryNeedsSustainedLow(t *testing.T) {
	f := healthy()
	g := newWith(Limits{MinFreeMem: Amount{Pct: 10}}, f)
	f.avail = gb // 6 %
	for i, want := range []string{Warn, Warn, Stop} {
		if s := g.Sample(); s.State != want {
			t.Fatalf("medida %d: %s, quiero %s (%s)", i, s.State, want, s.Reason)
		}
	}
	f.avail = 8 * gb
	if s := g.Sample(); s.State != OK {
		t.Fatalf("se recupera: %+v", s)
	}
}

func TestSelfMemory(t *testing.T) {
	f := healthy()
	g := newWith(Limits{MaxSelfMem: gb}, f)
	f.selfMem = 900 << 20
	if s := g.Sample(); s.State != Warn {
		t.Fatalf("90 %% del máximo: %+v", s)
	}
	f.selfMem = 2 * gb
	g.Sample()
	if s := g.Sample(); s.State != Stop || !strings.Contains(s.Reason, "goSniffer usa 2.0 GB") {
		t.Fatalf("%+v", s)
	}
}

func TestCPUWindow(t *testing.T) {
	f := healthy()
	g := newWith(Limits{MaxCPU: 90, Interval: time.Second, CPUWindow: 3 * time.Second}, f)
	f.tick(95)
	if s := g.Sample(); s.State != Warn {
		t.Fatalf("un pico avisa: %+v", s)
	}
	f.tick(95)
	g.Sample()
	f.tick(95)
	if s := g.Sample(); s.State != Stop {
		t.Fatalf("ventana llena: %+v", s)
	}
	f.tick(10) // la media baja de 90
	if s := g.Sample(); s.State != OK {
		t.Fatalf("%+v", s)
	}
}

func TestDiskAndPreflight(t *testing.T) {
	f := healthy()
	l := Limits{MinFreeDisk: Amount{Bytes: 10 * gb}, Paths: []string{"captures"}}
	if err := newWith(l, f).Preflight(); err != nil {
		t.Fatal(err)
	}
	f.diskFree = 15 * gb
	if s := newWith(l, f).Sample(); s.State != Warn {
		t.Fatalf("cerca del mínimo: %+v", s)
	}
	f.diskFree = 2 * gb
	err := newWith(l, f).Preflight()
	if !errors.Is(err, ErrTripped) || !strings.Contains(err.Error(), "espacio libre") {
		t.Fatalf("%v", err)
	}
	g := newWith(l, f)
	if s := g.Sample(); s.State != Warn {
		t.Fatalf("primera medida avisa: %+v", s)
	}
	if s := g.Sample(); s.State != Stop {
		t.Fatalf("segunda detiene: %+v", s)
	}
}

func TestOffMeansOff(t *testing.T) {
	f := healthy()
	f.avail, f.diskFree, f.selfMem = 1, 1, 100*gb
	g := newWith(Limits{Paths: []string{"."}}, f)
	f.tick(100)
	for range 5 {
		if s := g.Sample(); s.State != OK {
			t.Fatalf("%+v", s)
		}
	}
}

func TestRealProbe(t *testing.T) {
	g := New(Limits{Paths: []string{t.TempDir()}})
	time.Sleep(50 * time.Millisecond)
	s := g.Sample()
	if s.Self == 0 {
		t.Error("sin memoria propia")
	}
	t.Logf("%+v", s)
}
