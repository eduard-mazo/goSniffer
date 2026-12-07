package iec104

import "strconv"

// Categorías para el filtro --filter.
const (
	CatDigital    = "digital"    // información de un punto (simple)
	CatDouble     = "double"     // información de punto doble
	CatStep       = "step"       // posición de tomas (step position)
	CatBitstring  = "bitstring"  // cadena de 32 bits
	CatAnalog     = "analog"     // valores medidos
	CatCounter    = "counter"    // totales integrados (contadores)
	CatProtection = "protection" // eventos de equipos de protección
	CatControl    = "control"    // comandos y consignas (dirección de control)
	CatSystem     = "system"     // interrogación, sincronización, fin de inicialización...
	CatParameter  = "parameter"  // parámetros (P_*)
	CatFile       = "file"       // transferencia de ficheros (F_*)
	CatLink       = "link"       // tramas S y U (APCI)
)

// Categories lista las categorías válidas (para ayuda y validación).
var Categories = []string{CatDigital, CatDouble, CatStep, CatBitstring, CatAnalog, CatCounter,
	CatProtection, CatControl, CatSystem, CatParameter, CatFile, CatLink}

type typeDef struct {
	Name   string
	Desc   string
	Cat    string
	decode func(r *reader, o *InfoObject)
}

// Tabla completa de identificadores de tipo de IEC 60870-5-101/104.
// Los tipos con CP24Time2a (2, 4, 6...) y C_TS_NA_1/C_CD_NA_1 no están
// permitidos en 104 pero se decodifican igualmente si aparecen.
var typeDefs = map[byte]typeDef{
	// --- Información de proceso en dirección de monitorización ---
	1:  {"M_SP_NA_1", "Single-point information", CatDigital, seq(siq)},
	2:  {"M_SP_TA_1", "Single-point information with time tag CP24Time2a", CatDigital, seq(siq, cp24)},
	3:  {"M_DP_NA_1", "Double-point information", CatDouble, seq(diq)},
	4:  {"M_DP_TA_1", "Double-point information with time tag CP24Time2a", CatDouble, seq(diq, cp24)},
	5:  {"M_ST_NA_1", "Step position information", CatStep, seq(vti, qds)},
	6:  {"M_ST_TA_1", "Step position information with time tag CP24Time2a", CatStep, seq(vti, qds, cp24)},
	7:  {"M_BO_NA_1", "Bitstring of 32 bit", CatBitstring, seq(bsi, qds)},
	8:  {"M_BO_TA_1", "Bitstring of 32 bit with time tag CP24Time2a", CatBitstring, seq(bsi, qds, cp24)},
	9:  {"M_ME_NA_1", "Measured value, normalized value", CatAnalog, seq(nva, qds)},
	10: {"M_ME_TA_1", "Measured value, normalized value with time tag CP24Time2a", CatAnalog, seq(nva, qds, cp24)},
	11: {"M_ME_NB_1", "Measured value, scaled value", CatAnalog, seq(sva, qds)},
	12: {"M_ME_TB_1", "Measured value, scaled value with time tag CP24Time2a", CatAnalog, seq(sva, qds, cp24)},
	13: {"M_ME_NC_1", "Measured value, short floating point number", CatAnalog, seq(r32, qds)},
	14: {"M_ME_TC_1", "Measured value, short floating point number with time tag CP24Time2a", CatAnalog, seq(r32, qds, cp24)},
	15: {"M_IT_NA_1", "Integrated totals", CatCounter, seq(bcr)},
	16: {"M_IT_TA_1", "Integrated totals with time tag CP24Time2a", CatCounter, seq(bcr, cp24)},
	17: {"M_EP_TA_1", "Event of protection equipment with time tag CP24Time2a", CatProtection, seq(sep, cp16("Elapsed"), cp24)},
	18: {"M_EP_TB_1", "Packed start events of protection equipment with time tag CP24Time2a", CatProtection, seq(spe, qdp, cp16("Duration"), cp24)},
	19: {"M_EP_TC_1", "Packed output circuit information of protection equipment with time tag CP24Time2a", CatProtection, seq(oci, qdp, cp16("OpTime"), cp24)},
	20: {"M_PS_NA_1", "Packed single-point information with status change detection", CatDigital, seq(scd, qds)},
	21: {"M_ME_ND_1", "Measured value, normalized value without quality descriptor", CatAnalog, seq(nva)},
	30: {"M_SP_TB_1", "Single-point information with time tag CP56Time2a", CatDigital, seq(siq, cp56("Time"))},
	31: {"M_DP_TB_1", "Double-point information with time tag CP56Time2a", CatDouble, seq(diq, cp56("Time"))},
	32: {"M_ST_TB_1", "Step position information with time tag CP56Time2a", CatStep, seq(vti, qds, cp56("Time"))},
	33: {"M_BO_TB_1", "Bitstring of 32 bit with time tag CP56Time2a", CatBitstring, seq(bsi, qds, cp56("Time"))},
	34: {"M_ME_TD_1", "Measured value, normalized value with time tag CP56Time2a", CatAnalog, seq(nva, qds, cp56("Time"))},
	35: {"M_ME_TE_1", "Measured value, scaled value with time tag CP56Time2a", CatAnalog, seq(sva, qds, cp56("Time"))},
	36: {"M_ME_TF_1", "Measured value, short floating point number with time tag CP56Time2a", CatAnalog, seq(r32, qds, cp56("Time"))},
	37: {"M_IT_TB_1", "Integrated totals with time tag CP56Time2a", CatCounter, seq(bcr, cp56("Time"))},
	38: {"M_EP_TD_1", "Event of protection equipment with time tag CP56Time2a", CatProtection, seq(sep, cp16("Elapsed"), cp56("Time"))},
	39: {"M_EP_TE_1", "Packed start events of protection equipment with time tag CP56Time2a", CatProtection, seq(spe, qdp, cp16("Duration"), cp56("Time"))},
	40: {"M_EP_TF_1", "Packed output circuit information of protection equipment with time tag CP56Time2a", CatProtection, seq(oci, qdp, cp16("OpTime"), cp56("Time"))},

	// --- Información de proceso en dirección de control ---
	45: {"C_SC_NA_1", "Single command", CatControl, seq(sco)},
	46: {"C_DC_NA_1", "Double command", CatControl, seq(dco)},
	47: {"C_RC_NA_1", "Regulating step command", CatControl, seq(rco)},
	48: {"C_SE_NA_1", "Set point command, normalized value", CatControl, seq(nva, qos)},
	49: {"C_SE_NB_1", "Set point command, scaled value", CatControl, seq(sva, qos)},
	50: {"C_SE_NC_1", "Set point command, short floating point number", CatControl, seq(r32, qos)},
	51: {"C_BO_NA_1", "Bitstring of 32 bit command", CatControl, seq(bsi)},
	58: {"C_SC_TA_1", "Single command with time tag CP56Time2a", CatControl, seq(sco, cp56("Time"))},
	59: {"C_DC_TA_1", "Double command with time tag CP56Time2a", CatControl, seq(dco, cp56("Time"))},
	60: {"C_RC_TA_1", "Regulating step command with time tag CP56Time2a", CatControl, seq(rco, cp56("Time"))},
	61: {"C_SE_TA_1", "Set point command, normalized value with time tag CP56Time2a", CatControl, seq(nva, qos, cp56("Time"))},
	62: {"C_SE_TB_1", "Set point command, scaled value with time tag CP56Time2a", CatControl, seq(sva, qos, cp56("Time"))},
	63: {"C_SE_TC_1", "Set point command, short floating point number with time tag CP56Time2a", CatControl, seq(r32, qos, cp56("Time"))},
	64: {"C_BO_TA_1", "Bitstring of 32 bit command with time tag CP56Time2a", CatControl, seq(bsi, cp56("Time"))},

	// --- Información de sistema ---
	70:  {"M_EI_NA_1", "End of initialization", CatSystem, seq(coi)},
	100: {"C_IC_NA_1", "Interrogation command", CatSystem, seq(qoi)},
	101: {"C_CI_NA_1", "Counter interrogation command", CatSystem, seq(qcc)},
	102: {"C_RD_NA_1", "Read command", CatSystem, seq()},
	103: {"C_CS_NA_1", "Clock synchronization command", CatSystem, seq(cp56("Time"))},
	104: {"C_TS_NA_1", "Test command", CatSystem, seq(fbp)},
	105: {"C_RP_NA_1", "Reset process command", CatSystem, seq(qrp)},
	106: {"C_CD_NA_1", "Delay acquisition command", CatSystem, seq(cp16("Delay"))},
	107: {"C_TS_TA_1", "Test command with time tag CP56Time2a", CatSystem, seq(tsc, cp56("Time"))},

	// --- Parámetros ---
	110: {"P_ME_NA_1", "Parameter of measured value, normalized value", CatParameter, seq(nva, qpm)},
	111: {"P_ME_NB_1", "Parameter of measured value, scaled value", CatParameter, seq(sva, qpm)},
	112: {"P_ME_NC_1", "Parameter of measured value, short floating point number", CatParameter, seq(r32, qpm)},
	113: {"P_AC_NA_1", "Parameter activation", CatParameter, seq(qpa)},

	// --- Transferencia de ficheros ---
	120: {"F_FR_NA_1", "File ready", CatFile, seq(nof, lof, frq)},
	121: {"F_SR_NA_1", "Section ready", CatFile, seq(nof, nos, lof, srq)},
	122: {"F_SC_NA_1", "Call directory, select file, call file, call section", CatFile, seq(nof, nos, scq)},
	123: {"F_LS_NA_1", "Last section, last segment", CatFile, seq(nof, nos, lsq, chs)},
	124: {"F_AF_NA_1", "ACK file, ACK section", CatFile, seq(nof, nos, afq)},
	125: {"F_SG_NA_1", "Segment", CatFile, seq(nof, nos, segment)},
	126: {"F_DR_TA_1", "Directory", CatFile, seq(nof, lof, sof, cp56("Created"))},
	127: {"F_SC_NB_1", "Query log - request archive file", CatFile, seq(nof, cp56("From"), cp56("To"))},
}

// TypeName devuelve el nombre mnemónico de un tipo (o "TYPE_<n>").
func TypeName(id byte) string {
	if d, ok := typeDefs[id]; ok {
		return d.Name
	}
	return "UNKNOWN"
}

// Causas de transmisión (COT, 6 bits).
var cotNames = map[byte]string{
	1:  "periodic/cyclic",
	2:  "background scan",
	3:  "spontaneous",
	4:  "initialized",
	5:  "request/requested",
	6:  "activation",
	7:  "activation confirmation",
	8:  "deactivation",
	9:  "deactivation confirmation",
	10: "activation termination",
	11: "return information caused by a remote command",
	12: "return information caused by a local command",
	13: "file transfer",
	20: "interrogated by station interrogation",
	37: "requested by general counter request",
	44: "unknown type identification",
	45: "unknown cause of transmission",
	46: "unknown common address of ASDU",
	47: "unknown information object address",
}

var cotShort = map[byte]string{
	1: "per/cyc", 2: "back", 3: "spont", 4: "init", 5: "req", 6: "act", 7: "actcon",
	8: "deact", 9: "deactcon", 10: "actterm", 11: "retrem", 12: "retloc", 13: "file",
	20: "inrogen", 37: "reqcogen", 44: "unknown-type", 45: "unknown-cause",
	46: "unknown-CA", 47: "unknown-IOA",
}

// CauseName devuelve la descripción de una causa de transmisión.
func CauseName(c byte) string {
	switch {
	case c >= 21 && c <= 36:
		return "interrogated by group " + itoa(int(c-20)) + " interrogation"
	case c >= 38 && c <= 41:
		return "requested by group " + itoa(int(c-37)) + " counter request"
	}
	if s, ok := cotNames[c]; ok {
		return s
	}
	if c >= 48 {
		return "private range"
	}
	return "reserved"
}

// CauseShort devuelve la abreviatura estándar de la causa.
func CauseShort(c byte) string {
	switch {
	case c >= 21 && c <= 36:
		return "inro" + itoa(int(c-20))
	case c >= 38 && c <= 41:
		return "reqco" + itoa(int(c-37))
	}
	if s, ok := cotShort[c]; ok {
		return s
	}
	return "cot" + itoa(int(c))
}

// Funciones de las tramas U.
type UFunc byte

const (
	UStartDTAct UFunc = 0x07
	UStartDTCon UFunc = 0x0B
	UStopDTAct  UFunc = 0x13
	UStopDTCon  UFunc = 0x23
	UTestFRAct  UFunc = 0x43
	UTestFRCon  UFunc = 0x83
)

var uNames = map[UFunc]string{
	UStartDTAct: "STARTDT act",
	UStartDTCon: "STARTDT con",
	UStopDTAct:  "STOPDT act",
	UStopDTCon:  "STOPDT con",
	UTestFRAct:  "TESTFR act",
	UTestFRCon:  "TESTFR con",
}

var uDescs = map[UFunc]string{
	UStartDTAct: "Start data transfer activation",
	UStartDTCon: "Start data transfer confirmation",
	UStopDTAct:  "Stop data transfer activation",
	UStopDTCon:  "Stop data transfer confirmation",
	UTestFRAct:  "Test frame activation",
	UTestFRCon:  "Test frame confirmation",
}

func (u UFunc) String() string {
	if s, ok := uNames[u]; ok {
		return s
	}
	return "U-UNKNOWN"
}

func itoa(i int) string { return strconv.Itoa(i) }
