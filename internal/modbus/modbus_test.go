package modbus

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/filter"
)

// adu construye una trama Modbus/TCP.
func adu(tid uint16, unit byte, pdu ...byte) []byte {
	b := make([]byte, 7, 7+len(pdu))
	binary.BigEndian.PutUint16(b[0:], tid)
	binary.BigEndian.PutUint16(b[4:], uint16(1+len(pdu)))
	b[6] = unit
	return append(b, pdu...)
}

var (
	client  = netip.MustParseAddrPort("10.0.0.1:40000")
	client2 = netip.MustParseAddrPort("10.0.0.3:40001")
	server  = netip.MustParseAddrPort("10.0.0.2:502")
	t0      = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

type harness struct {
	t   *testing.T
	out bytes.Buffer
	d   *Decoder
	num uint64
	now time.Time
}

func newHarness(t *testing.T, o Options) *harness {
	h := &harness{t: t, now: t0}
	o.Out = &h.out
	h.d = NewDecoder(o)
	return h
}

func (h *harness) send(from netip.AddrPort, role capture.Role, frame []byte) string {
	h.num++
	h.now = h.now.Add(2 * time.Millisecond)
	m := &capture.Meta{Num: h.num, Time: h.now, Role: role}
	if from == server {
		m.Src, m.Dst = server, client
		m.Conn = capture.ConnKey{Client: client, Server: server}
	} else {
		m.Src, m.Dst = from, server
		m.Conn = capture.ConnKey{Client: from, Server: server}
	}
	h.out.Reset()
	h.d.HandleFrame(m, frame)
	return h.out.String()
}

func (h *harness) req(frame []byte) string {
	return h.send(client, capture.RoleToServer, frame)
}
func (h *harness) resp(frame []byte) string {
	return h.send(server, capture.RoleToClient, frame)
}

func mustContain(t *testing.T, s string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(s, w) {
			t.Errorf("output missing %q\n%s", w, s)
		}
	}
}

func TestFrame(t *testing.T) {
	good := adu(1, 1, 3, 0, 0, 0, 2)
	tests := []struct {
		name    string
		buf     []byte
		n, skip int
	}{
		{"complete", good, len(good), 0},
		{"two frames", append(append([]byte{}, good...), good...), len(good), 0},
		{"partial", good[:9], 0, 0},
		{"header only", good[:5], 0, 0},
		{"bad protocol id", []byte{0, 1, 0, 1, 0, 6, 1, 3}, 0, 1},
		{"length too small", []byte{0, 1, 0, 0, 0, 1, 1, 3}, 0, 1},
		{"length too big", []byte{0, 1, 0, 0, 1, 0, 1, 3}, 0, 1},
		{"function code zero", []byte{0, 1, 0, 0, 0, 2, 1, 0}, 0, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n, skip := Frame(tc.buf)
			if n != tc.n || skip != tc.skip {
				t.Errorf("Frame = (%d,%d), want (%d,%d)", n, skip, tc.n, tc.skip)
			}
		})
	}
}

func TestReadHoldingRegistersWithFloat(t *testing.T) {
	h := newHarness(t, Options{Float32: "cdab"})
	s := h.req(adu(7, 1, 3, 0x00, 0x64, 0x00, 0x02))
	mustContain(t, s, "Request", "FC03 Read Holding Registers", "Start Address:        100 (0x0064)", "Quantity of Registers: 2")
	// 12.5 = 0x41480000, en orden CDAB → registros 0x0000 0x4148
	s = h.resp(adu(7, 1, 3, 4, 0x00, 0x00, 0x41, 0x48))
	mustContain(t, s, "Response", "[100]    0x0000", "[101]    0x4148  u16=16712",
		"[100-101]     f32(CDAB)=12.5", "Request In:           frame #1", "Response Time:        2.000 ms")
	if strings.Contains(s, "⚠") {
		t.Errorf("unexpected warning:\n%s", s)
	}
}

// Regresión: una respuesta de Read Coils con byte count 3 ocupa 4 bytes,
// igual que una petición; antes se interpretaba como petición.
func TestReadCoilsResponseNotMistakenForRequest(t *testing.T) {
	h := newHarness(t, Options{})
	h.req(adu(1, 1, 1, 0x00, 0x0A, 0x00, 0x13)) // 19 bobinas desde 10
	s := h.resp(adu(1, 1, 1, 3, 0xCD, 0x6B, 0x05))
	mustContain(t, s, "Response", "19 coils", "[10-17]       1 0 1 1 0 0 1 1", "[26-28]       1 0 1")
	if strings.Contains(s, "[29") {
		t.Errorf("bits beyond requested quantity shown:\n%s", s)
	}
}

// Sin rol por puerto, el sentido se deduce de la petición pendiente.
func TestDirectionInferredFromPending(t *testing.T) {
	h := newHarness(t, Options{})
	h.send(client, capture.RoleUnknown, adu(9, 1, 1, 0x00, 0x00, 0x00, 0x08))
	s := h.send(server, capture.RoleUnknown, adu(9, 1, 1, 1, 0xFF))
	mustContain(t, s, "Response", "8 coils")
}

func TestExceptionResponse(t *testing.T) {
	h := newHarness(t, Options{})
	h.req(adu(2, 1, 3, 0xFF, 0xFF, 0x00, 0x01))
	s := h.resp(adu(2, 1, 0x83, 0x02))
	mustContain(t, s, "Exception", "131 (0x83) – Exception to Read Holding Registers", "2 (0x02) Illegal Data Address")
	var sum bytes.Buffer
	h.d.Summary(&sum)
	mustContain(t, sum.String(), "Responses:                1 (exceptions: 1)", "02 Illegal Data Address")
}

func TestTransactionsArePerConnection(t *testing.T) {
	h := newHarness(t, Options{})
	h.req(adu(1, 1, 3, 0x00, 0x0A, 0x00, 0x01))
	h.send(client2, capture.RoleToServer, adu(1, 1, 3, 0x00, 0x14, 0x00, 0x01))
	s := h.resp(adu(1, 1, 3, 2, 0x00, 0x05)) // respuesta a client (dirección 10)
	mustContain(t, s, "[10]")
	if h.d.st.reused != 0 {
		t.Errorf("same TID on different connections counted as reuse")
	}
}

func TestUnmatchedResponseAndTimeout(t *testing.T) {
	h := newHarness(t, Options{Timeout: time.Second})
	s := h.resp(adu(5, 1, 3, 2, 0, 1))
	mustContain(t, s, "no matching request seen", "[+0]")

	h.req(adu(6, 1, 4, 0, 0, 0, 1))
	h.out.Reset()
	h.d.Tick(h.now.Add(500 * time.Millisecond))
	if h.out.Len() != 0 {
		t.Errorf("timeout reported too early")
	}
	h.d.Tick(h.now.Add(2 * time.Second))
	mustContain(t, h.out.String(), "no response after 1s to request #2", "FC04 Read Input Registers")
	if len(h.d.pending) != 0 {
		t.Errorf("pending not cleared")
	}
}

func TestTransactionIDReuseWarning(t *testing.T) {
	h := newHarness(t, Options{})
	h.req(adu(3, 1, 3, 0, 0, 0, 1))
	s := h.req(adu(3, 1, 3, 0, 0, 0, 1))
	mustContain(t, s, "transaction ID 0x0003 reused while request #1 is still unanswered")
}

func TestWriteRequests(t *testing.T) {
	h := newHarness(t, Options{})
	mustContain(t, h.req(adu(1, 1, 5, 0x00, 0xAC, 0xFF, 0x00)), "Output Value:         ON (0xFF00)")
	mustContain(t, h.req(adu(2, 1, 5, 0x00, 0xAC, 0x12, 0x34)), "illegal coil value 0x1234")
	mustContain(t, h.req(adu(3, 1, 6, 0x00, 0x01, 0xFF, 0xFE)), "Register Value:       65534 (0xFFFE)", "i16=-2")
	mustContain(t, h.req(adu(4, 1, 15, 0x00, 0x13, 0x00, 0x0A, 0x02, 0xCD, 0x01)),
		"Quantity of Outputs:  10", "[19-26]       1 0 1 1 0 0 1 1", "[27-28]       1 0")
	mustContain(t, h.req(adu(5, 1, 16, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02)),
		"[1]      0x000A  u16=10", "[2]      0x0102  u16=258")
	mustContain(t, h.req(adu(6, 1, 16, 0x00, 0x01, 0x00, 0x02, 0x03, 0x00, 0x0A, 0x01)),
		"byte count 3 does not match quantity 2 (expected 4)")
	mustContain(t, h.req(adu(7, 1, 3, 0x00, 0x00, 0x00, 200)), "quantity 200 out of range 1..125")
	// Respuesta de escritura múltiple que no coincide con la petición.
	h.req(adu(8, 1, 16, 0x00, 0x01, 0x00, 0x01, 0x02, 0x00, 0x01))
	mustContain(t, h.resp(adu(8, 1, 16, 0x00, 0x02, 0x00, 0x01)), "does not echo request")
}

func TestOtherFunctions(t *testing.T) {
	h := newHarness(t, Options{})
	mustContain(t, h.req(adu(1, 1, 8, 0x00, 0x00, 0xA5, 0x37)), "Sub-function:         0 (0x0000) Return Query Data", "A5 37")
	mustContain(t, h.req(adu(2, 1, 22, 0x00, 0x04, 0x00, 0xF2, 0x00, 0x25)), "AND Mask:             0x00F2", "OR Mask:              0x0025")
	mustContain(t, h.req(adu(3, 1, 23, 0x00, 0x03, 0x00, 0x06, 0x00, 0x0E, 0x00, 0x03, 0x06, 0, 0xFF, 0, 0xFF, 0, 0xFF)),
		"Read Start Address:   3 (0x0003)", "Write Start Address:  14 (0x000E)", "[14]     0x00FF")
	mustContain(t, h.resp(adu(3, 1, 23, 0x0C, 0, 0xFE, 0x0A, 0xCD, 0, 1, 0, 3, 0, 0x0D, 0, 0xFF)), "[3]      0x00FE", "[8]      0x00FF")

	h.req(adu(4, 1, 24, 0x04, 0xDE))
	mustContain(t, h.resp(adu(4, 1, 24, 0x00, 0x06, 0x00, 0x02, 0x01, 0xB8, 0x12, 0x84)), "FIFO Count:           2", "[+1]     0x1284")

	h.req(adu(5, 1, 11))
	mustContain(t, h.resp(adu(5, 1, 11, 0xFF, 0xFF, 0x01, 0x08)), "Status:               busy (0xFFFF)", "Event Count:          264")

	h.req(adu(6, 1, 17))
	mustContain(t, h.resp(adu(6, 1, 17, 4, 'P', 'L', 'C', 0xFF)), `Server ID:            50 4C 43  "PLC"`, "Run Indicator:        0xFF (ON)")

	h.req(adu(7, 1, 20, 0x0E, 6, 0, 4, 0, 1, 0, 2, 6, 0, 3, 0, 9, 0, 2))
	mustContain(t, h.resp(adu(7, 1, 20, 0x0C, 0x05, 0x06, 0x0D, 0xFE, 0x00, 0x20, 0x05, 0x06, 0x33, 0xCD, 0x00, 0x40)),
		"Sub-response 1: ref=6, 2 registers", "[+0]     0x0DFE", "Sub-response 2: ref=6, 2 registers")

	h.req(adu(8, 1, 7))
	mustContain(t, h.resp(adu(8, 1, 7, 0x6D)), "Output Data:          0x6D (01101101)")
}

func TestReadDeviceIdentification(t *testing.T) {
	h := newHarness(t, Options{})
	mustContain(t, h.req(adu(1, 1, 0x2B, 0x0E, 0x01, 0x00)), "Read Device ID Code:  1 (basic device identification (stream))")
	resp := []byte{0x2B, 0x0E, 0x01, 0x81, 0x00, 0x00, 0x03,
		0x00, 0x04, 'A', 'C', 'M', 'E',
		0x01, 0x03, 'X', '-', '1',
		0x02, 0x04, 'v', '1', '.', '2'}
	mustContain(t, h.resp(adu(1, 1, resp...)), "Conformity Level:     0x81 (basic (stream and individual access))",
		`VendorName           "ACME"`, `ProductCode          "X-1"`, `MajorMinorRevision   "v1.2"`)
}

func TestFilters(t *testing.T) {
	addrs, _ := filter.Parse("100-110", 65535)
	units, _ := filter.Parse("1", 255)
	h := newHarness(t, Options{Addrs: addrs, Units: units})
	if s := h.req(adu(1, 1, 3, 0, 200, 0, 5)); s != "" {
		t.Errorf("request outside address filter shown:\n%s", s)
	}
	if s := h.resp(adu(1, 1, 3, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)); s != "" {
		t.Errorf("response to filtered request shown:\n%s", s)
	}
	if s := h.req(adu(2, 1, 3, 0, 98, 0, 5)); s == "" { // 98..102 se solapa
		t.Errorf("overlapping request hidden")
	}
	if s := h.req(adu(3, 2, 3, 0, 100, 0, 1)); s != "" {
		t.Errorf("other unit shown")
	}
	funcs, _ := filter.Parse("16", 127)
	h2 := newHarness(t, Options{Funcs: funcs})
	if s := h2.req(adu(1, 1, 3, 0, 0, 0, 1)); s != "" {
		t.Errorf("function filter ignored")
	}
	if s := h2.resp(adu(2, 1, 0x90, 0x04)); s == "" {
		t.Errorf("exception for filtered function hidden")
	}
}

func TestOrder32(t *testing.T) {
	w := []byte{0xA, 0xB, 0xC, 0xD}
	cases := map[string]uint32{"abcd": 0x0A0B0C0D, "cdab": 0x0C0D0A0B, "badc": 0x0B0A0D0C, "dcba": 0x0D0C0B0A}
	for ord, want := range cases {
		if got := order32(w, ord); got != want {
			t.Errorf("order32(%s) = %08X, want %08X", ord, got, want)
		}
	}
}

func TestMaxItemsAndInt32(t *testing.T) {
	h := newHarness(t, Options{MaxItems: 2, Int32: "abcd"})
	h.req(adu(1, 1, 4, 0, 0, 0, 4))
	s := h.resp(adu(1, 1, 4, 8, 0xFF, 0xFF, 0xFF, 0xFE, 0, 0, 0, 1))
	mustContain(t, s, "[0-1]         i32(ABCD)=-2  u32=4294967294", "... 2 more registers")
	if strings.Contains(s, "[2]") {
		t.Errorf("max-items ignored:\n%s", s)
	}
}

func TestCompactOutput(t *testing.T) {
	h := newHarness(t, Options{Compact: true})
	h.req(adu(1, 1, 3, 0, 10, 0, 1))
	s := h.resp(adu(1, 1, 3, 2, 0x01, 0x00))
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "Response  TID=0x0001 Unit=1 | FC03 Read Holding Registers | 1 registers | RTT") ||
		!strings.Contains(lines[1], "[10]     0x0100  u16=256") {
		t.Errorf("compact output:\n%s", s)
	}
}

// rtu añade el CRC a una trama RTU.
func rtu(b ...byte) []byte {
	c := CRC16(b)
	return append(b, byte(c), byte(c>>8))
}

func TestCRC16(t *testing.T) {
	// Ejemplo de la especificación: 01 03 00 00 00 0A → CRC C5 CD
	f := rtu(0x01, 0x03, 0x00, 0x00, 0x00, 0x0A)
	if f[6] != 0xC5 || f[7] != 0xCD {
		t.Errorf("CRC = %02X %02X, want C5 CD", f[6], f[7])
	}
}

func TestRTUFrame(t *testing.T) {
	req := rtu(1, 3, 0, 0, 0, 2)
	resp := rtu(1, 3, 4, 0, 1, 0, 2)
	exc := rtu(1, 0x83, 2)
	w16 := rtu(1, 16, 0, 1, 0, 2, 4, 0, 10, 1, 2)
	mei := rtu(1, 0x2B, 0x0E, 1, 0)
	tests := []struct {
		name    string
		buf     []byte
		n, skip int
	}{
		{"request", req, 8, 0},
		{"response (length from byte count)", resp, 9, 0},
		{"pipelined frames", append(append([]byte{}, req...), resp...), 8, 0},
		{"exception", exc, 5, 0},
		{"write multiple", w16, len(w16), 0},
		{"MEI found by CRC scan", mei, len(mei), 0},
		{"partial", resp[:6], 0, 0},
		{"bad CRC", append(append([]byte{}, req[:6]...), 0, 0), 0, 1},
		{"zero function", []byte{1, 0, 0, 0}, 0, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n, skip := RTUFrame(tc.buf)
			if n != tc.n || skip != tc.skip {
				t.Errorf("RTUFrame = (%d,%d), want (%d,%d)", n, skip, tc.n, tc.skip)
			}
		})
	}
}

func TestRTUDecoder(t *testing.T) {
	h := newHarness(t, Options{RTU: true, Float32: "abcd"})
	s := h.req(rtu(17, 3, 0x00, 0x6B, 0x00, 0x02))
	mustContain(t, s, "ModbusRTU", "Request   Unit=17 | FC03 Read Holding Registers | addr=107 qty=2",
		"Slave Address:        17", "(valid)")
	s = h.resp(rtu(17, 3, 4, 0x41, 0x48, 0x00, 0x00))
	mustContain(t, s, "Response  Unit=17", "[107-108]     f32(ABCD)=12.5", "Request In:           frame #1")
	if strings.Contains(s, "TID") || strings.Contains(s, "MBAP") {
		t.Errorf("RTU output mentions MBAP/TID:\n%s", s)
	}
	bad := rtu(17, 6, 0, 1, 0, 3)
	bad[len(bad)-1] ^= 0xFF
	mustContain(t, h.req(bad), "CRC mismatch", "INVALID")
}
