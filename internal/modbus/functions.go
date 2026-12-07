package modbus

import "fmt"

// DefaultPort es el puerto TCP estándar de Modbus/TCP.
const DefaultPort = 502

// Códigos de función públicos (Modbus Application Protocol v1.1b3).
const (
	FuncReadCoils             = 0x01
	FuncReadDiscreteInputs    = 0x02
	FuncReadHoldingRegisters  = 0x03
	FuncReadInputRegisters    = 0x04
	FuncWriteSingleCoil       = 0x05
	FuncWriteSingleRegister   = 0x06
	FuncReadExceptionStatus   = 0x07
	FuncDiagnostics           = 0x08
	FuncGetCommEventCounter   = 0x0B
	FuncGetCommEventLog       = 0x0C
	FuncWriteMultipleCoils    = 0x0F
	FuncWriteMultipleRegs     = 0x10
	FuncReportServerID        = 0x11
	FuncReadFileRecord        = 0x14
	FuncWriteFileRecord       = 0x15
	FuncMaskWriteRegister     = 0x16
	FuncReadWriteMultipleRegs = 0x17
	FuncReadFIFOQueue         = 0x18
	FuncEncapsulatedInterface = 0x2B
)

var funcNames = map[byte]string{
	FuncReadCoils:             "Read Coils",
	FuncReadDiscreteInputs:    "Read Discrete Inputs",
	FuncReadHoldingRegisters:  "Read Holding Registers",
	FuncReadInputRegisters:    "Read Input Registers",
	FuncWriteSingleCoil:       "Write Single Coil",
	FuncWriteSingleRegister:   "Write Single Register",
	FuncReadExceptionStatus:   "Read Exception Status",
	FuncDiagnostics:           "Diagnostics",
	FuncGetCommEventCounter:   "Get Comm Event Counter",
	FuncGetCommEventLog:       "Get Comm Event Log",
	FuncWriteMultipleCoils:    "Write Multiple Coils",
	FuncWriteMultipleRegs:     "Write Multiple Registers",
	FuncReportServerID:        "Report Server ID",
	FuncReadFileRecord:        "Read File Record",
	FuncWriteFileRecord:       "Write File Record",
	FuncMaskWriteRegister:     "Mask Write Register",
	FuncReadWriteMultipleRegs: "Read/Write Multiple Registers",
	FuncReadFIFOQueue:         "Read FIFO Queue",
	FuncEncapsulatedInterface: "Encapsulated Interface Transport",
}

// FuncName devuelve el nombre de un código de función (sin el bit de excepción).
func FuncName(fc byte) string {
	fc &= 0x7F
	if s, ok := funcNames[fc]; ok {
		return s
	}
	if (fc >= 65 && fc <= 72) || (fc >= 100 && fc <= 110) {
		return "User-defined function"
	}
	return "Unknown function"
}

var exceptionNames = map[byte]string{
	0x01: "Illegal Function",
	0x02: "Illegal Data Address",
	0x03: "Illegal Data Value",
	0x04: "Server Device Failure",
	0x05: "Acknowledge",
	0x06: "Server Device Busy",
	0x08: "Memory Parity Error",
	0x0A: "Gateway Path Unavailable",
	0x0B: "Gateway Target Device Failed to Respond",
}

// ExceptionName devuelve la descripción de un código de excepción.
func ExceptionName(c byte) string {
	if s, ok := exceptionNames[c]; ok {
		return s
	}
	return "Unknown exception"
}

var diagSubNames = map[uint16]string{
	0x00: "Return Query Data",
	0x01: "Restart Communications Option",
	0x02: "Return Diagnostic Register",
	0x03: "Change ASCII Input Delimiter",
	0x04: "Force Listen Only Mode",
	0x0A: "Clear Counters and Diagnostic Register",
	0x0B: "Return Bus Message Count",
	0x0C: "Return Bus Communication Error Count",
	0x0D: "Return Bus Exception Error Count",
	0x0E: "Return Server Message Count",
	0x0F: "Return Server No Response Count",
	0x10: "Return Server NAK Count",
	0x11: "Return Server Busy Count",
	0x12: "Return Bus Character Overrun Count",
	0x14: "Clear Overrun Counter and Flag",
}

func diagSubName(s uint16) string {
	if n, ok := diagSubNames[s]; ok {
		return n
	}
	return "Reserved"
}

var devIDObjects = map[byte]string{
	0x00: "VendorName",
	0x01: "ProductCode",
	0x02: "MajorMinorRevision",
	0x03: "VendorUrl",
	0x04: "ProductName",
	0x05: "ModelName",
	0x06: "UserApplicationName",
}

func devIDObjectName(id byte) string {
	if s, ok := devIDObjects[id]; ok {
		return s
	}
	if id >= 0x80 {
		return fmt.Sprintf("Private object 0x%02X", id)
	}
	return fmt.Sprintf("Reserved object 0x%02X", id)
}

var devIDCodes = map[byte]string{
	1: "basic device identification (stream)",
	2: "regular device identification (stream)",
	3: "extended device identification (stream)",
	4: "one specific identification object",
}

var conformityLevels = map[byte]string{
	0x01: "basic (stream only)",
	0x02: "regular (stream only)",
	0x03: "extended (stream only)",
	0x81: "basic (stream and individual access)",
	0x82: "regular (stream and individual access)",
	0x83: "extended (stream and individual access)",
}

// Órdenes de bytes válidos para interpretar valores de 32 bits.
var byteOrders = map[string]bool{"abcd": true, "cdab": true, "badc": true, "dcba": true}

// ValidOrder indica si ord es un orden de bytes admitido ("" = desactivado).
func ValidOrder(ord string) bool { return ord == "" || byteOrders[ord] }
