// Package filter implementa listas de valores y rangos numéricos usados por
// los filtros de línea de comandos (puntos IOA, direcciones Modbus, unidades...).
package filter

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Ranges es un conjunto de rangos cerrados [Lo, Hi]. Un Ranges vacío (nil)
// significa "sin filtro" y coincide con cualquier valor.
type Ranges []Range

// Range es un intervalo cerrado.
type Range struct{ Lo, Hi uint64 }

// Parse interpreta expresiones como "100", "[100,101]", "100-200,300" o
// "1, 5-7". max es el valor máximo admitido (inclusive).
func Parse(s string, max uint64) (Ranges, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out Ranges
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := part, part
		if i := strings.Index(part, "-"); i > 0 {
			lo, hi = strings.TrimSpace(part[:i]), strings.TrimSpace(part[i+1:])
		}
		l, err := parseUint(lo)
		if err != nil {
			return nil, fmt.Errorf("valor no válido %q", part)
		}
		h, err := parseUint(hi)
		if err != nil {
			return nil, fmt.Errorf("valor no válido %q", part)
		}
		if l > h {
			return nil, fmt.Errorf("rango invertido %q", part)
		}
		if h > max {
			return nil, fmt.Errorf("valor %q fuera de rango (máximo %d)", part, max)
		}
		out = append(out, Range{l, h})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Lo < out[j].Lo })
	return out, nil
}

// parseUint acepta decimal o hexadecimal con prefijo 0x.
func parseUint(s string) (uint64, error) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return strconv.ParseUint(s[2:], 16, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

// Active indica si el filtro restringe algo.
func (r Ranges) Active() bool { return len(r) > 0 }

// Contains devuelve true si v está en algún rango (o si el filtro está vacío).
func (r Ranges) Contains(v uint64) bool {
	if len(r) == 0 {
		return true
	}
	for _, x := range r {
		if v >= x.Lo && v <= x.Hi {
			return true
		}
	}
	return false
}

// Overlaps devuelve true si [lo, hi] intersecta algún rango (o si el filtro está vacío).
func (r Ranges) Overlaps(lo, hi uint64) bool {
	if len(r) == 0 {
		return true
	}
	for _, x := range r {
		if lo <= x.Hi && hi >= x.Lo {
			return true
		}
	}
	return false
}
