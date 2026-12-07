package cmd

import (
	"io"
	"strings"

	"github.com/spf13/cobra"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/filter"
	"iec104sniffer/internal/iec104"
	"iec104sniffer/internal/process"
)

var (
	iecCapture captureFlags
	iecFilter  string
	iecPoints  string
	iecCA      string
	iecK       int
	iecCOTSize int
	iecCASize  int
	iecIOASize int
)

var iec104Cmd = &cobra.Command{
	Use:   "iec104",
	Short: "Captura y decodifica tramas IEC 60870-5-104",
	Long: `Captura y decodifica tramas IEC 60870-5-104 (APCI I/S/U y todos los tipos ASDU
de IEC 60870-5-101/104), con reensamblado TCP, control de secuencia N(S)/N(R)
y filtros por tipo, punto (IOA) y dirección común (CA).

Categorías para --filter: ` + strings.Join(iec104.Categories, ", ") + `
También se aceptan nombres de tipo (M_ME_NC_1) o IDs numéricos (13).`,
	Example: `  Sniffer sniff iec104 --ip 192.168.1.10
  Sniffer sniff iec104 -i eth0 --target 10.0.0.5 --filter analog,digital --points 100-200,305
  Sniffer sniff iec104 -r captura.pcapng --compact --filter control,link`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		types, err := iec104.ParseTypeFilter(iecFilter)
		if err != nil {
			return err
		}
		points, err := filter.Parse(iecPoints, 1<<24-1)
		if err != nil {
			return err
		}
		cas, err := filter.Parse(iecCA, 65535)
		if err != nil {
			return err
		}
		params := iec104.Params{COTSize: iecCOTSize, CASize: iecCASize, IOASize: iecIOASize}
		if err := params.Validate(); err != nil {
			return err
		}
		cmd.SilenceUsage = true
		return iecCapture.run(cmd.Context(), func(w io.Writer, st *process.Store) capture.Protocol {
			return iec104.NewDecoder(iec104.Options{
				Types:   types,
				Points:  points,
				CAs:     cas,
				K:       iecK,
				Params:  params,
				Compact: iecCapture.compact,
				Raw:     iecCapture.raw,
				Store:   st,
				Out:     w,
			})
		})
	},
}

func init() {
	sniffCmd.AddCommand(iec104Cmd)
	iecCapture.register(iec104Cmd, iec104.DefaultPort)
	f := iec104Cmd.Flags()
	f.StringVar(&iecFilter, "filter", "", "Filtro por tipo: categorías, nombres (M_ME_NC_1) o IDs, separados por comas")
	f.StringVar(&iecPoints, "points", "", "Puntos IOA a mostrar, p.ej. [100,101] o 100-200,305")
	f.StringVar(&iecCA, "ca", "", "Direcciones comunes de ASDU a mostrar, p.ej. 1,2 o 1-10")
	f.IntVar(&iecK, "k", 12, "Parámetro k: avisar si hay más I-frames sin confirmar (0 = desactivado)")
	f.IntVar(&iecCOTSize, "cot-size", 2, "Octetos de la causa de transmisión (1 o 2; 104 estándar = 2)")
	f.IntVar(&iecCASize, "ca-size", 2, "Octetos de la dirección común de ASDU (1 o 2; 104 estándar = 2)")
	f.IntVar(&iecIOASize, "ioa-size", 3, "Octetos de la dirección de objeto de información (1, 2 o 3; 104 estándar = 3)")
}
