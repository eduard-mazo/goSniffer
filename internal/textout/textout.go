// Package textout da formato común (estilo Wireshark) a las tramas decodificadas
// de todos los protocolos, en modo detallado o compacto.
package textout

import (
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	heavyRule = "============================================================"
	lightRule = "------------------------------------------------------------"
)

// Row es una línea "Clave: Valor". Si Key está vacío se imprime solo Value.
type Row struct{ Key, Value string }

// Section agrupa filas bajo un título.
type Section struct {
	Title string
	Rows  []Row
	// Compact indica que las filas también se muestran en modo compacto
	// (p.ej. objetos de información o valores de registros).
	Compact bool
}

// Report es la representación de una trama lista para imprimir.
type Report struct {
	Num      uint64 // número de paquete en la captura
	Time     time.Time
	Proto    string
	Src, Dst string
	Dir      string // p.ej. "TX · Master → Slave"
	Summary  string // resumen de una línea
	Sections []Section
	Warnings []string
	Raw      []byte
}

// Write imprime el reporte en una sola escritura para que no se intercalen líneas.
func (r *Report) Write(w io.Writer, compact, raw bool) {
	var b strings.Builder
	if compact {
		fmt.Fprintf(&b, "%s #%-6d %-7s %s → %s", r.Time.Format("15:04:05.000"), r.Num, r.Proto, r.Src, r.Dst)
		if r.Dir != "" {
			fmt.Fprintf(&b, "  %s", r.Dir)
		}
		fmt.Fprintf(&b, "  %s\n", r.Summary)
		for _, s := range r.Sections {
			if !s.Compact {
				continue
			}
			for _, row := range s.Rows {
				b.WriteString("    ")
				if row.Key != "" {
					b.WriteString(row.Key)
					b.WriteString(": ")
				}
				b.WriteString(row.Value)
				b.WriteByte('\n')
			}
		}
		for _, wn := range r.Warnings {
			fmt.Fprintf(&b, "    ⚠ %s\n", wn)
		}
		if raw && len(r.Raw) > 0 {
			fmt.Fprintf(&b, "    RAW: %s\n", Flat(r.Raw))
		}
		io.WriteString(w, b.String())
		return
	}

	b.WriteString(heavyRule + "\n")
	hdr := func(k, v string) { fmt.Fprintf(&b, "%-14s%s\n", k+":", v) }
	hdr("Frame", fmt.Sprintf("#%d", r.Num))
	hdr("Timestamp", r.Time.Format("2006-01-02 15:04:05.000000"))
	hdr("Protocol", r.Proto)
	hdr("Source", r.Src)
	hdr("Destination", r.Dst)
	if r.Dir != "" {
		hdr("Direction", r.Dir)
	}
	if r.Summary != "" {
		hdr("Summary", r.Summary)
	}
	b.WriteString(lightRule + "\n")
	for _, s := range r.Sections {
		if s.Title != "" {
			b.WriteString(s.Title + "\n")
		}
		for _, row := range s.Rows {
			if row.Key == "" {
				fmt.Fprintf(&b, "   %s\n", row.Value)
			} else {
				k := row.Key + ":"
				if len(k) < 22 {
					k += strings.Repeat(" ", 22-len(k))
				} else {
					k += " "
				}
				fmt.Fprintf(&b, "   %s%s\n", k, row.Value)
			}
		}
	}
	for _, wn := range r.Warnings {
		fmt.Fprintf(&b, "⚠  %s\n", wn)
	}
	if raw && len(r.Raw) > 0 {
		b.WriteString(lightRule + "\n")
		b.WriteString("RAW:\n")
		b.WriteString(Dump(r.Raw))
	}
	io.WriteString(w, b.String())
}

// Event imprime un evento de una línea (TCP, avisos de sesión, timeouts...).
func Event(w io.Writer, t time.Time, num uint64, proto, src, dst, msg string) {
	fmt.Fprintf(w, "%s #%-6d %-7s %s → %s  %s\n", t.Format("15:04:05.000"), num, proto, src, dst, msg)
}

// Flat devuelve los bytes como "68 04 07 00 ...".
func Flat(data []byte) string {
	var b strings.Builder
	b.Grow(len(data) * 3)
	for i, c := range data {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%02X", c)
	}
	return b.String()
}

// Dump devuelve un volcado hexadecimal con desplazamiento y columna ASCII.
func Dump(data []byte) string {
	var b strings.Builder
	for i := 0; i < len(data); i += 16 {
		line := data[i:min(i+16, len(data))]
		fmt.Fprintf(&b, " %04X: ", i)
		for j := range 16 {
			if j == 8 {
				b.WriteByte(' ')
			}
			if j < len(line) {
				fmt.Fprintf(&b, "%02X ", line[j])
			} else {
				b.WriteString("   ")
			}
		}
		b.WriteString(" |")
		for _, c := range line {
			if c >= 0x20 && c < 0x7F {
				b.WriteByte(c)
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString("|\n")
	}
	return b.String()
}
