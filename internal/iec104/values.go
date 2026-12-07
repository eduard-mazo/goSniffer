package iec104

import (
	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/process"
)

// values convierte los objetos de información con valor de una ASDU en
// valores de proceso. El punto pertenece al servidor (estación controlada).
func (d *Decoder) values(m *capture.Meta, asdu *ASDU) []process.Value {
	def, known := typeDefs[asdu.TypeID]
	if !known {
		return nil
	}
	var out []process.Value
	for i := range asdu.Objects {
		o := &asdu.Objects[i]
		if !o.HasNum {
			continue
		}
		out = append(out, process.Value{
			Time:     m.Time,
			Frame:    m.Num,
			Proto:    process.IEC104,
			Device:   m.Conn.Server.Addr().String(),
			Src:      m.Src.String(),
			Dst:      m.Dst.String(),
			Station:  uint32(asdu.CommonAddr),
			Addr:     o.IOA,
			Type:     def.Name,
			Kind:     def.Cat,
			Cause:    CauseShort(asdu.Cause),
			Negative: asdu.Negative,
			Command:  def.Cat == CatControl,
			Num:      o.Num,
			HasNum:   true,
			Text:     o.Get(o.ValueField),
			Quality:  o.Get("Q"),
			DevTime:  o.Get("Time"),
		})
	}
	return out
}
