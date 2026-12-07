// Package tcpstream reensambla flujos TCP unidireccionales y los corta en
// tramas de protocolo de aplicación mediante una función Framer.
//
// Resuelve los casos que un análisis "un segmento = una trama" no cubre:
// varias tramas en un mismo segmento, tramas partidas entre segmentos,
// retransmisiones/solapamientos y huecos por pérdida de captura (tras un
// hueco el Framer resincroniza descartando bytes hasta encontrar una
// cabecera válida).
//
// Los segmentos que llegan antes que su predecesor (desorden) se retienen
// hasta HoldTime o MaxHeld segmentos; si el hueco se completa se entregan en
// orden, y si no, se declara un hueco (pérdida) y se continúa. Así la salida
// nunca queda bloqueada más de HoldTime.
package tcpstream

import (
	"net/netip"
	"sort"
	"time"
)

// Framer examina el inicio de buf (no vacío) y devuelve:
//   - n > 0: hay una trama completa de n bytes al inicio de buf.
//   - skip > 0: los primeros skip bytes no son una cabecera válida y deben descartarse.
//   - ambos 0: se necesitan más datos.
type Framer func(buf []byte) (n, skip int)

// Key identifica una dirección de una conexión TCP.
type Key struct{ Src, Dst netip.AddrPort }

// Result describe lo ocurrido al procesar un segmento.
type Result struct {
	Frames         [][]byte
	Retransmission bool   // el segmento completo ya se había visto
	GapBytes       uint32 // bytes perdidos antes de este segmento
	Discarded      []byte // bytes descartados por el Framer (no válidos)
	Leftover       int    // bytes incompletos pendientes al cerrar (FIN/RST)
	OutOfOrder     bool   // el segmento llegó tarde y completó un hueco
	Held           bool   // el segmento llegó adelantado y quedó retenido
}

type heldSeg struct {
	seq  uint32
	data []byte
	t    time.Time
	num  uint64
}

type half struct {
	next   uint32
	synced bool
	buf    []byte
	last   time.Time
	held   []heldSeg // segmentos adelantados, ordenados por seq
}

// Reassembler mantiene el estado de cada dirección de cada conexión.
type Reassembler struct {
	framer    Framer
	maxBuffer int
	halves    map[Key]*half
	// HoldTime es el tiempo máximo que se retiene un segmento adelantado
	// esperando a su predecesor (0 = sin reordenación: hueco inmediato).
	HoldTime time.Duration
	// MaxHeld es el máximo de segmentos retenidos por dirección.
	MaxHeld int
	// PacketNum es una etiqueta opaca del paquete en curso (número de trama)
	// que se conserva con los segmentos retenidos y se devuelve en Flush.
	PacketNum uint64
}

// New crea un reensamblador. maxBuffer limita los bytes pendientes por
// dirección sin formar una trama (protección contra tráfico no reconocido).
func New(f Framer, maxBuffer int) *Reassembler {
	if maxBuffer <= 0 {
		maxBuffer = 1 << 16
	}
	return &Reassembler{framer: f, maxBuffer: maxBuffer, halves: make(map[Key]*half),
		HoldTime: 500 * time.Millisecond, MaxHeld: 32}
}

// Segment procesa un segmento TCP. payload no se retiene tras la llamada.
func (r *Reassembler) Segment(k Key, t time.Time, seq uint32, syn, fin, rst bool, payload []byte) Result {
	var res Result
	h := r.halves[k]
	if h == nil {
		h = &half{}
		r.halves[k] = h
	}
	h.last = t

	if syn {
		// Nueva conexión: el primer byte de datos tiene seq+1.
		h.next = seq + 1
		h.synced = true
		h.buf = nil
		h.held = nil
		seq++
	}

	if len(payload) > 0 {
		if !h.synced {
			// Captura iniciada a mitad de la conexión.
			h.next = seq
			h.synced = true
		}
		diff := int32(seq - h.next)
		switch {
		case diff > 0 && r.HoldTime > 0:
			// Adelantado: retener a la espera del predecesor.
			res.Held = true
			if !r.hold(h, seq, payload, t) {
				res.Retransmission = true
			}
			if len(h.held) > r.MaxHeld {
				r.forceGap(h, &res)
			}
		case diff > 0:
			r.gapTo(h, seq, &res)
			r.appendData(h, payload, &res)
		default:
			had := len(h.held) > 0
			if !r.appendTrimmed(h, seq, payload, &res) {
				res.Retransmission = true
			} else if had && diff == 0 {
				res.OutOfOrder = true
			}
			r.drain(h, &res)
		}
	}

	if fin || rst {
		for len(h.held) > 0 {
			r.forceGap(h, &res)
		}
		res.Leftover = len(h.buf)
		delete(r.halves, k)
	}
	return res
}

// appendTrimmed añade los bytes nuevos de un segmento que empieza en o antes
// de h.next. Devuelve false si no aportaba nada (retransmisión).
func (r *Reassembler) appendTrimmed(h *half, seq uint32, payload []byte, res *Result) bool {
	overlap := int(int32(h.next - seq))
	if overlap >= len(payload) {
		return false
	}
	r.appendData(h, payload[overlap:], res)
	return true
}

func (r *Reassembler) appendData(h *half, p []byte, res *Result) {
	h.buf = append(h.buf, p...)
	h.next += uint32(len(p))
	r.extract(h, res)
}

// hold guarda una copia del segmento; devuelve false si ya estaba retenido.
func (r *Reassembler) hold(h *half, seq uint32, p []byte, t time.Time) bool {
	for _, x := range h.held {
		if x.seq == seq && len(x.data) >= len(p) {
			return false
		}
	}
	h.held = append(h.held, heldSeg{seq: seq, data: append([]byte(nil), p...), t: t, num: r.PacketNum})
	next := h.next
	sort.Slice(h.held, func(i, j int) bool { return int32(h.held[i].seq-next) < int32(h.held[j].seq-next) })
	return true
}

// drain entrega los segmentos retenidos que ya son contiguos.
func (r *Reassembler) drain(h *half, res *Result) {
	for len(h.held) > 0 {
		x := h.held[0]
		if int32(x.seq-h.next) > 0 {
			return
		}
		h.held = h.held[1:]
		r.appendTrimmed(h, x.seq, x.data, res)
	}
	h.held = nil
}

// gapTo declara perdidos los bytes hasta seq y descarta la trama a medias.
func (r *Reassembler) gapTo(h *half, seq uint32, res *Result) {
	res.GapBytes += seq - h.next
	if len(h.buf) > 0 {
		res.Discarded = append(res.Discarded, h.buf...)
	}
	h.buf = nil
	h.next = seq
}

// forceGap renuncia a esperar el hueco anterior al primer segmento retenido.
func (r *Reassembler) forceGap(h *half, res *Result) {
	if len(h.held) == 0 {
		return
	}
	r.gapTo(h, h.held[0].seq, res)
	r.drain(h, res)
}

// FlushResult son las tramas liberadas por Flush/Acked para una dirección.
// Time y Num son los del primer segmento retenido liberado.
type FlushResult struct {
	Key  Key
	Time time.Time
	Num  uint64
	Result
}

// Flush declara como pérdidas los huecos que llevan más de HoldTime sin
// completarse (respecto a now) y devuelve lo liberado.
func (r *Reassembler) Flush(now time.Time) []FlushResult {
	var out []FlushResult
	for k, h := range r.halves {
		if len(h.held) == 0 || now.Sub(h.held[0].t) < r.HoldTime {
			continue
		}
		fr := FlushResult{Key: k, Time: h.held[0].t, Num: h.held[0].num}
		for len(h.held) > 0 && now.Sub(h.held[0].t) >= r.HoldTime {
			r.forceGap(h, &fr.Result)
		}
		out = append(out, fr)
	}
	return out
}

// Acked informa de un ACK visto en sentido contrario a k. Si confirma bytes
// posteriores al hueco que se está esperando, el extremo sí los recibió y
// fue la captura la que los perdió: el hueco se declara de inmediato.
func (r *Reassembler) Acked(k Key, ack uint32) (FlushResult, bool) {
	h := r.halves[k]
	if h == nil || len(h.held) == 0 || int32(ack-h.next) <= 0 {
		return FlushResult{}, false
	}
	fr := FlushResult{Key: k, Time: h.held[0].t, Num: h.held[0].num}
	for len(h.held) > 0 && int32(ack-h.next) > 0 {
		r.forceGap(h, &fr.Result)
	}
	return fr, true
}

func (r *Reassembler) extract(h *half, res *Result) {
	for len(h.buf) > 0 {
		n, skip := r.framer(h.buf)
		if skip > 0 {
			if skip > len(h.buf) {
				skip = len(h.buf)
			}
			res.Discarded = append(res.Discarded, h.buf[:skip]...)
			h.buf = h.buf[skip:]
			continue
		}
		if n <= 0 || n > len(h.buf) {
			break
		}
		frame := make([]byte, n)
		copy(frame, h.buf[:n])
		res.Frames = append(res.Frames, frame)
		h.buf = h.buf[n:]
	}
	if len(h.buf) == 0 {
		h.buf = nil
	} else if len(h.buf) > r.maxBuffer {
		res.Discarded = append(res.Discarded, h.buf...)
		h.buf = nil
	} else if cap(h.buf) > 4*len(h.buf)+4096 {
		// Compactar para no retener el arreglo grande original.
		h.buf = append([]byte(nil), h.buf...)
	}
}

// Close olvida ambas direcciones de una conexión (p.ej. tras un RST).
func (r *Reassembler) Close(a, b netip.AddrPort) {
	delete(r.halves, Key{a, b})
	delete(r.halves, Key{b, a})
}

// Expire elimina las direcciones sin actividad desde before y devuelve cuántas.
func (r *Reassembler) Expire(before time.Time) int {
	n := 0
	for k, h := range r.halves {
		if h.last.Before(before) {
			delete(r.halves, k)
			n++
		}
	}
	return n
}

// Len devuelve el número de direcciones activas.
func (r *Reassembler) Len() int { return len(r.halves) }
