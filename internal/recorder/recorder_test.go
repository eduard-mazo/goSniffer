package recorder

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/rotate"
	"iec104sniffer/internal/testutil/pcapbuild"
)

func samplePcap(t *testing.T, n int) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := pcapbuild.New(&buf)
	if err != nil {
		t.Fatal(err)
	}
	c := w.NewConn("10.0.0.1:50000", "10.0.0.2:2404")
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	for range n {
		if err := c.FromServer([]byte{0x68, 4, 0x43, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// readAll lee todos los paquetes de los ficheros pcap de dir, en orden.
func readAll(t *testing.T, dir string) (files int, pkts [][]byte) {
	t.Helper()
	paths, _ := filepath.Glob(filepath.Join(dir, "*.pcap"))
	sort.Strings(paths)
	for _, p := range paths {
		src, err := capture.OpenFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for {
			d, _, err := src.ReadPacketData()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			pkts = append(pkts, append([]byte(nil), d...))
		}
		src.Close()
	}
	return len(paths), pkts
}

func TestRunRotatesAndPreservesPackets(t *testing.T) {
	in := samplePcap(t, 20)
	src, err := capture.NewReaderSource(bytes.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	w, err := NewWriter(rotate.Options{Dir: dir, Prefix: "cap", MaxSize: 600}, src.LinkType(), 65535)
	if err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), src, w, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	files, got := readAll(t, dir)
	if files < 3 {
		t.Fatalf("expected several rotated files, got %d", files)
	}
	ref, _ := capture.NewReaderSource(bytes.NewReader(in))
	var want [][]byte
	for {
		d, _, err := ref.ReadPacketData()
		if err != nil {
			break
		}
		want = append(want, append([]byte(nil), d...))
	}
	if len(got) != len(want) || w.Packets != uint64(len(want)) {
		t.Fatalf("got %d packets in %d files, want %d", len(got), files, len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("packet %d differs", i)
		}
	}
	for _, p := range mustGlob(t, dir) {
		if st, _ := os.Stat(p); st.Size() > 600+100 {
			t.Errorf("%s is %d bytes, limit 600 (+1 packet)", p, st.Size())
		}
	}
}

func TestTeeRecordsWhatTheEngineReads(t *testing.T) {
	in := samplePcap(t, 3)
	src, _ := capture.NewReaderSource(bytes.NewReader(in))
	dir := t.TempDir()
	w, _ := NewWriter(rotate.Options{Dir: dir, Prefix: "cap"}, src.LinkType(), 0)
	tee := Tee(src, w)
	n := 0
	for {
		if _, _, err := tee.ReadPacketData(); err != nil {
			break
		}
		n++
	}
	if tee.Err != nil {
		t.Fatal(tee.Err)
	}
	w.Close()
	files, got := readAll(t, dir)
	if files != 1 || len(got) != n || n != 6 {
		t.Fatalf("files=%d recorded=%d read=%d", files, len(got), n)
	}
}

func mustGlob(t *testing.T, dir string) []string {
	t.Helper()
	p, err := filepath.Glob(filepath.Join(dir, "*.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
