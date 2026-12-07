package cmd

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/filter"
	"iec104sniffer/internal/modbus"
	"iec104sniffer/internal/process"
)

var (
	mbCapture  captureFlags
	mbUnits    string
	mbFuncs    string
	mbAddrs    string
	mbFloat32  string
	mbInt32    string
	mbMaxItems int
	mbTimeout  time.Duration
	mbRTU      bool
)

var modbusCmd = &cobra.Command{
	Use:   "modbus",
	Short: "Sniffer para protocolo Modbus TCP",
	Long: `Captura y decodifica Modbus/TCP: todos los códigos de función públicos
(01-08, 11, 12, 15-17, 20-24, 43/14) sobre TCP, UDP (--udp) o RTU encapsulado
(--rtu), excepciones, emparejado petición/respuesta
con tiempo de respuesta, detección de peticiones sin respuesta y validación
de cantidades y byte counts según la especificación.

Órdenes de bytes para --float32/--int32 (A = primer byte en la trama):
  abcd  big-endian           cdab  palabras intercambiadas (word swap)
  badc  bytes intercambiados dcba  little-endian
  none  no mostrar`,
	Example: `  Sniffer sniff modbus --ip 192.168.1.10
  Sniffer sniff modbus -i eth0 --unit 1 --func 3,16 --addr 100-120 --float32 abcd
  Sniffer sniff modbus -r planta.pcap --compact --int32 cdab
  Sniffer sniff modbus -i eth0 --rtu --port 4001          # pasarela RTU sobre TCP
  Sniffer sniff modbus -i eth0 --udp                       # Modbus/UDP`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		units, err := filter.Parse(mbUnits, 255)
		if err != nil {
			return fmt.Errorf("--unit: %w", err)
		}
		funcs, err := filter.Parse(mbFuncs, 127)
		if err != nil {
			return fmt.Errorf("--func: %w", err)
		}
		addrs, err := filter.Parse(mbAddrs, 65535)
		if err != nil {
			return fmt.Errorf("--addr: %w", err)
		}
		f32, err := parseOrder(mbFloat32)
		if err != nil {
			return fmt.Errorf("--float32: %w", err)
		}
		i32, err := parseOrder(mbInt32)
		if err != nil {
			return fmt.Errorf("--int32: %w", err)
		}
		cmd.SilenceUsage = true
		return mbCapture.run(cmd.Context(), func(w io.Writer, st *process.Store) capture.Protocol {
			return modbus.NewDecoder(modbus.Options{
				Units:    units,
				Funcs:    funcs,
				Addrs:    addrs,
				Float32:  f32,
				Int32:    i32,
				MaxItems: mbMaxItems,
				Timeout:  mbTimeout,
				RTU:      mbRTU,
				UDP:      mbCapture.udp,
				Compact:  mbCapture.compact,
				Raw:      mbCapture.raw,
				Store:    st,
				Out:      w,
			})
		})
	},
}

func parseOrder(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "none" || s == "off" {
		s = ""
	}
	if !modbus.ValidOrder(s) {
		return "", fmt.Errorf("orden de bytes no válido %q (abcd, cdab, badc, dcba o none)", s)
	}
	return s, nil
}

func init() {
	sniffCmd.AddCommand(modbusCmd)
	mbCapture.register(modbusCmd, modbus.DefaultPort)
	f := modbusCmd.Flags()
	f.BoolVar(&mbCapture.udp, "udp", false, "Modbus sobre UDP en lugar de TCP")
	f.BoolVar(&mbRTU, "rtu", false, "Modbus RTU encapsulado (sin MBAP, con CRC), típico de pasarelas serie-Ethernet")
	f.StringVar(&mbUnits, "unit", "", "Unit ID(s) a mostrar, p.ej. 1,2 o 1-10")
	f.StringVar(&mbFuncs, "func", "", "Código(s) de función a mostrar, p.ej. 3,16")
	f.StringVar(&mbAddrs, "addr", "", "Mostrar solo transacciones que toquen estas direcciones, p.ej. 100-120,400")
	f.StringVar(&mbFloat32, "float32", "cdab", "Interpretar pares de registros como float32 con este orden de bytes")
	f.StringVar(&mbInt32, "int32", "none", "Interpretar pares de registros como int32/uint32 con este orden de bytes")
	f.IntVar(&mbMaxItems, "max-items", 0, "Máximo de registros/bits listados por trama (0 = todos)")
	f.DurationVar(&mbTimeout, "timeout", 5*time.Second, "Tiempo máximo de espera de respuesta antes de avisar")
}
