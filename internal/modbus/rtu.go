package modbus

import "fmt"

// Modbus RTU sobre TCP ("RTU encapsulado", típico de pasarelas serie-Ethernet):
// [dirección esclavo][código de función][datos][CRC-16 little-endian], sin
// cabecera MBAP. Al no haber campo de longitud, el tamaño se deduce del
// código de función (forma de petición o de respuesta) y se confirma con el CRC.

const rtuMaxFrame = 256

// CRC16 calcula el CRC Modbus (polinomio 0xA001, valor inicial 0xFFFF).
func CRC16(b []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, c := range b {
		crc ^= uint16(c)
		for range 8 {
			if crc&1 != 0 {
				crc = crc>>1 ^ 0xA001
			} else {
				crc >>= 1
			}
		}
	}
	return crc
}

func crcOK(f []byte) bool {
	n := len(f)
	return n >= 4 && CRC16(f[:n-2]) == uint16(f[n-2])|uint16(f[n-1])<<8
}

// rtuCandidates devuelve las longitudes totales posibles de la trama que
// empieza en buf. needMore indica que falta algún byte para calcular alguna.
// Un resultado nil sin needMore significa "longitud no deducible".
func rtuCandidates(buf []byte) (cands []int, needMore bool) {
	fc := buf[1]
	at := func(i int) (int, bool) {
		if i >= len(buf) {
			needMore = true
			return 0, false
		}
		return int(buf[i]), true
	}
	add := func(n int) { cands = append(cands, n) }
	if fc&0x80 != 0 {
		add(5)
		return
	}
	switch fc {
	case FuncReadCoils, FuncReadDiscreteInputs, FuncReadHoldingRegisters, FuncReadInputRegisters:
		add(8)
		if bc, ok := at(2); ok {
			add(5 + bc)
		}
	case FuncWriteSingleCoil, FuncWriteSingleRegister, FuncDiagnostics:
		add(8)
	case FuncReadExceptionStatus:
		add(4)
		add(5)
	case FuncGetCommEventCounter:
		add(4)
		add(8)
	case FuncGetCommEventLog, FuncReportServerID:
		add(4)
		if bc, ok := at(2); ok {
			add(5 + bc)
		}
	case FuncWriteMultipleCoils, FuncWriteMultipleRegs:
		add(8)
		if bc, ok := at(6); ok {
			add(9 + bc)
		}
	case FuncReadFileRecord, FuncWriteFileRecord:
		if bc, ok := at(2); ok {
			add(5 + bc)
		}
	case FuncMaskWriteRegister:
		add(10)
	case FuncReadWriteMultipleRegs:
		if bc, ok := at(2); ok {
			add(5 + bc)
		}
		if bc, ok := at(10); ok {
			add(13 + bc)
		}
	case FuncReadFIFOQueue:
		add(6)
		if hi, ok := at(2); ok {
			if lo, ok := at(3); ok {
				add(6 + (hi<<8 | lo))
			}
		}
	}
	return
}

// RTUFrame implementa tcpstream.Framer para Modbus RTU sobre TCP.
func RTUFrame(buf []byte) (n, skip int) {
	if len(buf) < 4 {
		return 0, 0
	}
	if buf[1] == 0 || buf[1] == 0x80 {
		return 0, 1
	}
	cands, needMore := rtuCandidates(buf)
	if cands == nil && !needMore {
		// Función sin longitud deducible (p.ej. 43 o definida por el usuario):
		// se busca el primer prefijo con CRC válido.
		for n := 4; n <= min(len(buf), rtuMaxFrame); n++ {
			if crcOK(buf[:n]) {
				return n, 0
			}
		}
		if len(buf) >= rtuMaxFrame {
			return 0, 1
		}
		return 0, 0
	}
	for _, c := range cands {
		if c > rtuMaxFrame {
			continue
		}
		if c > len(buf) {
			needMore = true
			continue
		}
		if crcOK(buf[:c]) {
			return c, 0
		}
	}
	if needMore {
		return 0, 0
	}
	return 0, 1
}

// ParseRTU decodifica una trama RTU completa.
func ParseRTU(b []byte) (*ADU, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("RTU frame too short (%d bytes)", len(b))
	}
	n := len(b)
	return &ADU{
		RTU:   true,
		Unit:  b[0],
		Func:  b[1],
		Data:  b[2 : n-2],
		CRC:   uint16(b[n-2]) | uint16(b[n-1])<<8,
		CRCOK: crcOK(b),
		Raw:   b,
	}, nil
}
