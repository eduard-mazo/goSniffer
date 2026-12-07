// Package recorder graba en disco los paquetes capturados, en ficheros pcap
// rotados, antes de cualquier decodificación: un fallo del decodificador
// nunca cuesta datos en bruto.
package recorder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/rotate"
)

// pcapHeaderLen y pcapRecordHeaderLen son los tamaños de las cabeceras pcap.
const (
	pcapHeaderLen       = 24
	pcapRecordHeaderLen = 16
)

// Writer escribe paquetes en ficheros pcap rotados.
type Writer struct {
	rot     *rotate.File
	lt      layers.LinkType
	snaplen uint32
	pw      *pcapgo.Writer
	cur     io.Writer

	Packets uint64
}

// NewWriter crea un escritor pcap. snaplen se anota en la cabecera de cada fichero.
func NewWriter(o rotate.Options, lt layers.LinkType, snaplen int) (*Writer, error) {
	o.Timestamped = true // un fichero pcap nunca se puede continuar
	if o.Ext == "" {
		o.Ext = ".pcap"
	}
	rot, err := rotate.New(o)
	if err != nil {
		return nil, err
	}
	if snaplen <= 0 {
		snaplen = 262144
	}
	return &Writer{rot: rot, lt: lt, snaplen: uint32(snaplen)}, nil
}

// WritePacket graba un paquete, abriendo un fichero nuevo si toca rotar.
func (w *Writer) WritePacket(ci gopacket.CaptureInfo, data []byte) error {
	out, isNew, err := w.rot.Next(ci.Timestamp, pcapRecordHeaderLen+len(data))
	if err != nil {
		return err
	}
	if isNew || out != w.cur {
		w.cur = out
		w.pw = pcapgo.NewWriterNanos(out)
	}
	if isNew {
		if err := w.pw.WriteFileHeader(w.snaplen, w.lt); err != nil {
			return err
		}
		w.rot.Account(pcapHeaderLen)
	}
	if ci.CaptureLength != len(data) {
		ci.CaptureLength = len(data)
	}
	if ci.Length < ci.CaptureLength {
		ci.Length = ci.CaptureLength
	}
	if err := w.pw.WritePacket(ci, data); err != nil {
		return err
	}
	w.Packets++
	return nil
}

// Flush vuelca a disco lo pendiente.
func (w *Writer) Flush() error { return w.rot.Flush() }

// Close cierra el fichero abierto.
func (w *Writer) Close() error { return w.rot.Close() }

// Path es el fichero abierto en este momento.
func (w *Writer) Path() string { return w.rot.Path() }

// Summary escribe las estadísticas de grabación.
func (w *Writer) Summary(out io.Writer, dir string) {
	fmt.Fprintln(out, "Recording")
	fmt.Fprintf(out, "   %-26s%d\n", "Packets written:", w.Packets)
	fmt.Fprintf(out, "   %-26s%d\n", "Bytes written:", w.rot.Bytes)
	fmt.Fprintf(out, "   %-26s%d in %s\n", "Files opened:", w.rot.Files, dir)
	if w.rot.Removed > 0 {
		fmt.Fprintf(out, "   %-26s%d (retention)\n", "Old files removed:", w.rot.Removed)
	}
}

// Tee devuelve una fuente que graba cada paquete en w antes de entregarlo.
// Los errores de escritura se guardan en Err y detienen la grabación (no la
// decodificación).
func Tee(src capture.Source, w *Writer) *TeeSource { return &TeeSource{Source: src, w: w} }

// TeeSource es una capture.Source que graba lo que lee.
type TeeSource struct {
	capture.Source
	w   *Writer
	Err error
}

// ReadPacketData implementa capture.Source.
func (t *TeeSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	data, ci, err := t.Source.ReadPacketData()
	switch {
	case err == nil:
		if t.Err == nil {
			t.Err = t.w.WritePacket(ci, data)
		}
	case errors.Is(err, capture.ErrTimeout):
		if t.Err == nil {
			t.Err = t.w.Flush()
		}
	}
	return data, ci, err
}

// Stats reenvía las estadísticas de la fuente en vivo ("" si no las tiene).
func (t *TeeSource) Stats() string {
	if s, ok := t.Source.(capture.StatsSource); ok {
		return s.Stats()
	}
	return ""
}

// Run graba todos los paquetes de src hasta fin de fichero o cancelación.
// progress, si no es nil, se llama tras cada paquete y en cada timeout.
func Run(ctx context.Context, src capture.Source, w *Writer, progress func()) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		data, ci, err := src.ReadPacketData()
		if err != nil {
			if errors.Is(err, capture.ErrTimeout) {
				if err := w.Flush(); err != nil {
					return err
				}
				if progress != nil {
					progress()
				}
				continue
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		if err := w.WritePacket(ci, data); err != nil {
			return err
		}
		if progress != nil {
			progress()
		}
	}
}

// Ticker devuelve una función que llama a f como mucho una vez por intervalo.
func Ticker(every time.Duration, f func()) func() {
	var last time.Time
	return func() {
		if now := time.Now(); now.Sub(last) >= every {
			last = now
			f()
		}
	}
}
