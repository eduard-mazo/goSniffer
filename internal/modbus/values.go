package modbus

import (
	"fmt"
	"math"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/process"
	"iec104sniffer/internal/textout"
)

var spaceKinds = map[string]string{
	process.Coils:     "coil",
	process.Discrete:  "discrete",
	process.Holding:   "holding",
	process.InputRegs: "input",
}

// valueBuilder construye los valores de proceso de una trama.
type valueBuilder struct {
	d     *Decoder
	m     *capture.Meta
	dev   string
	unit  byte
	fc    byte
	cmd   bool
	out   []process.Value
	named []textout.Row // filas "[100-101] Tank level = 12.5 m" para la salida
}

func (b *valueBuilder) add(space string, addr uint32, num float64, text string, sig *process.Signal, lbl string) {
	cause := "read"
	if b.cmd {
		cause = "write"
	}
	b.out = append(b.out, process.Value{
		Time:    b.m.Time,
		Frame:   b.m.Num,
		Proto:   process.Modbus,
		Device:  b.dev,
		Src:     b.m.Src.String(),
		Dst:     b.m.Dst.String(),
		Station: uint32(b.unit),
		Space:   space,
		Addr:    addr,
		Type:    fmt.Sprintf("FC%02d", b.fc),
		Kind:    spaceKinds[space],
		Cause:   cause,
		Command: b.cmd,
		Num:     num,
		HasNum:  true,
		Text:    text,
	})
	if sig != nil {
		b.named = append(b.named, textout.Row{Value: fmt.Sprintf("%-13s %s", lbl, sig.Describe(num, true))})
	}
}

// regs convierte registros de 16 bits; las señales de 32 bits del mapa
// consumen dos registros consecutivos con su orden de bytes.
func (b *valueBuilder) regs(space string, start uint16, raw []byte) {
	n := len(raw) / 2
	for i := 0; i < n; {
		addr := uint32(start) + uint32(i)
		sig := b.d.opt.Store.Signal(process.Modbus, b.dev, uint32(b.unit), space, addr)
		if sig != nil && sig.Words() == 2 && i+1 < n {
			u := order32(raw[2*i:2*i+4], sig.Order)
			var num float64
			switch sig.DataType {
			case "f32":
				num = float64(math.Float32frombits(u))
			case "i32":
				num = float64(int32(u))
			default:
				num = float64(u)
			}
			b.add(space, addr, num, process.FormatNum(num), sig, fmt.Sprintf("[%d-%d]", addr, addr+1))
			i += 2
			continue
		}
		v := be16(raw[2*i:])
		num := float64(v)
		if sig != nil && sig.DataType == "i16" {
			num = float64(int16(v))
		}
		b.add(space, addr, num, process.FormatNum(num), sig, fmt.Sprintf("[%d]", addr))
		i++
	}
}

func (b *valueBuilder) bits(space string, start uint16, raw []byte, count int) {
	count = min(count, len(raw)*8)
	for i := range count {
		addr := uint32(start) + uint32(i)
		v := float64(raw[i/8] >> (i % 8) & 1)
		sig := b.d.opt.Store.Signal(process.Modbus, b.dev, uint32(b.unit), space, addr)
		b.add(space, addr, v, process.FormatNum(v), sig, fmt.Sprintf("[%d]", addr))
	}
}

// values extrae los valores leídos (respuestas emparejadas con su petición,
// que es la que da la dirección) y los escritos (peticiones de escritura).
func (d *Decoder) values(m *capture.Meta, a *ADU, resp bool, req *Request) ([]process.Value, []textout.Row) {
	fc := a.Func
	if fc&0x80 != 0 {
		return nil, nil
	}
	b := &valueBuilder{d: d, m: m, dev: m.Conn.Server.Addr().String(), unit: a.Unit, fc: fc, cmd: !resp}
	data := a.Data
	if resp {
		if req == nil || req.Func != fc || !req.HasRange || len(data) < 1 {
			return nil, nil
		}
		vals := data[1:]
		if int(data[0]) < len(vals) {
			vals = vals[:data[0]]
		}
		switch fc {
		case FuncReadCoils:
			b.bits(process.Coils, req.Addr, vals, int(req.Qty))
		case FuncReadDiscreteInputs:
			b.bits(process.Discrete, req.Addr, vals, int(req.Qty))
		case FuncReadHoldingRegisters, FuncReadWriteMultipleRegs:
			b.regs(process.Holding, req.Addr, vals)
		case FuncReadInputRegisters:
			b.regs(process.InputRegs, req.Addr, vals)
		}
		return b.out, b.named
	}
	switch fc {
	case FuncWriteSingleCoil:
		if len(data) == 4 {
			v := 0.0
			if be16(data[2:]) == 0xFF00 {
				v = 1
			}
			addr := uint32(be16(data))
			sig := d.opt.Store.Signal(process.Modbus, b.dev, uint32(a.Unit), process.Coils, addr)
			b.add(process.Coils, addr, v, coilValue(be16(data[2:])), sig, fmt.Sprintf("[%d]", addr))
		}
	case FuncWriteSingleRegister:
		if len(data) == 4 {
			b.regs(process.Holding, be16(data), data[2:4])
		}
	case FuncWriteMultipleCoils:
		if len(data) >= 5 {
			bc := min(int(data[4]), len(data)-5)
			b.bits(process.Coils, be16(data), data[5:5+bc], int(be16(data[2:])))
		}
	case FuncWriteMultipleRegs:
		if len(data) >= 5 {
			bc := min(int(data[4]), len(data)-5)
			b.regs(process.Holding, be16(data), data[5:5+bc])
		}
	case FuncReadWriteMultipleRegs:
		if len(data) >= 9 {
			bc := min(int(data[8]), len(data)-9)
			b.regs(process.Holding, be16(data[4:]), data[9:9+bc])
		}
	}
	return b.out, b.named
}
