package tcpstream

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// framer de prueba: [0xAA, len, payload...]
func testFramer(buf []byte) (int, int) {
	if buf[0] != 0xAA {
		if i := bytes.IndexByte(buf, 0xAA); i > 0 {
			return 0, i
		}
		return 0, len(buf)
	}
	if len(buf) < 2 {
		return 0, 0
	}
	n := 2 + int(buf[1])
	if len(buf) < n {
		return 0, 0
	}
	return n, 0
}

var (
	key = Key{netip.MustParseAddrPort("10.0.0.1:2404"), netip.MustParseAddrPort("10.0.0.2:40000")}
	t0  = time.Unix(0, 0)
)

func frame(payload ...byte) []byte { return append([]byte{0xAA, byte(len(payload))}, payload...) }

func TestMultipleFramesInOneSegment(t *testing.T) {
	r := New(testFramer, 0)
	data := append(frame(1, 2), frame(3)...)
	res := r.Segment(key, t0, 100, false, false, false, data)
	if len(res.Frames) != 2 {
		t.Fatalf("frames = %d, want 2", len(res.Frames))
	}
	if !bytes.Equal(res.Frames[1], frame(3)) {
		t.Errorf("second frame = % X", res.Frames[1])
	}
}

func TestFrameSplitAcrossSegments(t *testing.T) {
	r := New(testFramer, 0)
	f := frame(1, 2, 3, 4)
	res := r.Segment(key, t0, 100, false, false, false, f[:3])
	if len(res.Frames) != 0 {
		t.Fatalf("partial frame delivered")
	}
	res = r.Segment(key, t0, 103, false, false, false, f[3:])
	if len(res.Frames) != 1 || !bytes.Equal(res.Frames[0], f) {
		t.Fatalf("reassembled = %v", res.Frames)
	}
}

func TestRetransmissionAndOverlap(t *testing.T) {
	r := New(testFramer, 0)
	f1, f2 := frame(1), frame(2)
	r.Segment(key, t0, 100, false, false, false, f1)
	res := r.Segment(key, t0, 100, false, false, false, f1)
	if !res.Retransmission || len(res.Frames) != 0 {
		t.Fatalf("retransmission not detected: %+v", res)
	}
	// Solapamiento: reenvía f1 + f2 juntos; solo f2 es nuevo.
	res = r.Segment(key, t0, 100, false, false, false, append(f1, f2...))
	if res.Retransmission || len(res.Frames) != 1 || !bytes.Equal(res.Frames[0], f2) {
		t.Fatalf("overlap handling wrong: %+v", res)
	}
}

func TestGapResync(t *testing.T) {
	r := New(testFramer, 0)
	r.HoldTime = 0 // hueco inmediato, sin esperar reordenación
	f := frame(1, 2, 3, 4)
	r.Segment(key, t0, 100, false, false, false, f[:3]) // trama incompleta
	// Se pierde el resto; llega un segmento posterior que empieza a mitad de
	// otra trama seguido de una trama válida.
	res := r.Segment(key, t0, 120, false, false, false, append([]byte{9, 9}, frame(7)...))
	if res.GapBytes != 17 {
		t.Errorf("gap = %d, want 17", res.GapBytes)
	}
	if len(res.Discarded) != 5 { // 3 bytes pendientes + 2 basura
		t.Errorf("discarded = %d, want 5", len(res.Discarded))
	}
	if len(res.Frames) != 1 || !bytes.Equal(res.Frames[0], frame(7)) {
		t.Errorf("frames after resync = %v", res.Frames)
	}
}

func TestSYNResetsAndSeqWraparound(t *testing.T) {
	r := New(testFramer, 0)
	isn := uint32(0xFFFFFFFE)
	r.Segment(key, t0, isn, true, false, false, nil)
	f := frame(1, 2, 3)
	// Primer byte en isn+1 = 0xFFFFFFFF; la trama cruza el desbordamiento.
	res := r.Segment(key, t0, isn+1, false, false, false, f[:2])
	res = r.Segment(key, t0, isn+3, false, false, false, f[2:])
	if len(res.Frames) != 1 || res.GapBytes != 0 {
		t.Fatalf("wraparound failed: %+v", res)
	}
}

func TestFINReportsLeftover(t *testing.T) {
	r := New(testFramer, 0)
	res := r.Segment(key, t0, 100, false, true, false, []byte{0xAA, 5, 1})
	if res.Leftover != 3 {
		t.Errorf("leftover = %d, want 3", res.Leftover)
	}
	if r.Len() != 0 {
		t.Errorf("stream not removed after FIN")
	}
}

func TestMaxBufferAndExpire(t *testing.T) {
	r := New(func([]byte) (int, int) { return 0, 0 }, 8) // nunca forma tramas
	res := r.Segment(key, t0, 1, false, false, false, make([]byte, 10))
	if len(res.Discarded) != 10 {
		t.Errorf("buffer limit not enforced: %d", len(res.Discarded))
	}
	r.Segment(key, t0, 11, false, false, false, []byte{1})
	if n := r.Expire(t0.Add(time.Second)); n != 1 {
		t.Errorf("expired = %d, want 1", n)
	}
}

func TestReorderRecovered(t *testing.T) {
	r := New(testFramer, 0)
	f1, f2, f3 := frame(1, 1), frame(2, 2), frame(3, 3)
	r.Segment(key, t0, 100, false, false, false, f1)
	// f3 llega antes que f2
	res := r.Segment(key, t0, 108, false, false, false, f3)
	if !res.Held || len(res.Frames) != 0 || res.GapBytes != 0 {
		t.Fatalf("early segment not held: %+v", res)
	}
	res = r.Segment(key, t0, 104, false, false, false, f2)
	if !res.OutOfOrder || res.GapBytes != 0 || len(res.Frames) != 2 ||
		!bytes.Equal(res.Frames[0], f2) || !bytes.Equal(res.Frames[1], f3) {
		t.Fatalf("reorder not recovered: %+v", res)
	}
}

func TestReorderTimeoutDeclaresGap(t *testing.T) {
	r := New(testFramer, 0)
	r.Segment(key, t0, 100, false, false, false, frame(1))
	r.Segment(key, t0, 110, false, false, false, frame(5))
	if out := r.Flush(t0.Add(100 * time.Millisecond)); len(out) != 0 {
		t.Fatalf("flushed before hold time: %+v", out)
	}
	out := r.Flush(t0.Add(time.Second))
	if len(out) != 1 || out[0].GapBytes != 7 || len(out[0].Frames) != 1 || out[0].Key != key {
		t.Fatalf("flush = %+v", out)
	}
}

func TestReorderMaxHeldAndDuplicates(t *testing.T) {
	r := New(testFramer, 0)
	r.MaxHeld = 2
	r.Segment(key, t0, 100, false, false, false, frame(1))
	r.Segment(key, t0, 110, false, false, false, frame(5))
	if res := r.Segment(key, t0, 110, false, false, false, frame(5)); !res.Retransmission {
		t.Errorf("duplicate held segment not flagged as retransmission")
	}
	r.Segment(key, t0, 113, false, false, false, frame(6))
	res := r.Segment(key, t0, 116, false, false, false, frame(7)) // supera MaxHeld
	if res.GapBytes != 7 || len(res.Frames) != 3 {
		t.Fatalf("max held not enforced: %+v", res)
	}
}

func TestFINFlushesHeld(t *testing.T) {
	r := New(testFramer, 0)
	r.Segment(key, t0, 100, false, false, false, frame(1))
	r.Segment(key, t0, 110, false, false, false, frame(5))
	res := r.Segment(key, t0, 113, false, true, false, nil)
	if res.GapBytes != 7 || len(res.Frames) != 1 {
		t.Fatalf("held data lost on FIN: %+v", res)
	}
}

func TestAckPastHoleDeclaresGap(t *testing.T) {
	r := New(testFramer, 0)
	r.Segment(key, t0, 100, false, false, false, frame(1))
	r.PacketNum = 7
	t1 := t0.Add(time.Millisecond)
	r.Segment(key, t1, 110, false, false, false, frame(5))
	// ACK del otro extremo que no llega al hueco: se sigue esperando.
	if _, ok := r.Acked(key, 103); ok {
		t.Fatalf("ACK before the hole released held data")
	}
	fr, ok := r.Acked(key, 113)
	if !ok || fr.GapBytes != 7 || len(fr.Frames) != 1 || fr.Num != 7 || !fr.Time.Equal(t1) {
		t.Fatalf("Acked = %+v, %v", fr, ok)
	}
}
