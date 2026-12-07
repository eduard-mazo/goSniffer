package cmd

import (
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/capture/live"
	"iec104sniffer/internal/recorder"
)

var recFlags struct {
	ip, iface, read string
	ports, targets  string
	bpf             string
	snaplen         int
	out, prefix     string
	status          time.Duration
	rot             rotateFlags
}

var recordCmd = &cobra.Command{
	Use:   "record",
	Short: "Graba el tráfico en bruto en ficheros pcap rotados (modo producción)",
	Long: `Graba en disco, sin decodificar, todo el tráfico TCP y UDP de los puertos
indicados (por defecto IEC 104 y Modbus) en ficheros pcap que se rotan por
tamaño o por tiempo, con retención por antigüedad, número de ficheros o espacio.

Es pasivo: solo escucha (puerto SPAN/espejo o TAP) y nunca transmite. Los
ficheros se pueden decodificar después con 'sniff ... --read' o abrir con
Wireshark. Pensado para ejecutarse como servicio (ver deploy/).

Con --read se re-graba un fichero existente troceado según la rotación (sin
filtrar por puertos).`,
	Example: `  Sniffer record -i eth1 --out /var/lib/gosniffer/pcap --rotate-size 100MB --rotate-every 1h --keep 7d --max-disk 20GB
  Sniffer record --ip 192.168.1.5 --port 2404 --target 10.1.1.20,10.1.1.21
  Sniffer record -i eth1 --port all --bpf "not port 22"
  Sniffer record -r grande.pcapng --out trozos --rotate-size 50MB`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		f := &recFlags
		var ports []uint16
		if p := strings.ToLower(strings.TrimSpace(f.ports)); p != "" && p != "all" {
			var err error
			if ports, err = parsePorts(f.ports); err != nil {
				return err
			}
		}
		targets, err := parseAddrs(f.targets)
		if err != nil {
			return err
		}
		ro, err := f.rot.options(f.out, f.prefix, ".pcap")
		if err != nil {
			return err
		}
		cmd.SilenceUsage = true

		var src capture.Source
		if f.read != "" {
			if src, err = capture.OpenFile(f.read); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "📂 Re-grabando %s en %s\n", f.read, f.out)
		} else {
			var ip netip.Addr
			if f.ip != "" {
				if ip, err = netip.ParseAddr(f.ip); err != nil {
					return fmt.Errorf("IP local no válida %q", f.ip)
				}
				ip = ip.Unmap()
			}
			dev, err := pickDevice(f.iface, ip)
			if err != nil {
				return err
			}
			withVLAN, plain := capture.BuildRecordBPF(ports, targets, f.bpf)
			ls, applied, err := live.Open(live.Options{Device: dev, Snaplen: f.snaplen, Filters: []string{withVLAN, plain}})
			if err != nil {
				return fmt.Errorf("no se pudo abrir la interfaz %s: %w", dev, err)
			}
			src = ls
			fmt.Fprintf(os.Stderr, "✅ Interfaz: %s | BPF: %s\n💾 Grabando en %s (rotación: %s)\nPresione Ctrl+C para detener.\n",
				dev, applied, f.out, describeRotation(f.rot))
		}
		defer src.Close()

		w, err := recorder.NewWriter(ro, src.LinkType(), f.snaplen)
		if err != nil {
			return err
		}
		var progress func()
		if f.status > 0 && f.read == "" {
			progress = recorder.Ticker(f.status, func() {
				fmt.Fprintf(os.Stderr, "%s  📼 %d paquetes → %s\n", time.Now().Format("15:04:05"), w.Packets, w.Path())
			})
			progress() // fija el instante inicial sin esperar al primer paquete
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		runErr := recorder.Run(ctx, src, w, progress)
		if err := w.Close(); err != nil && runErr == nil {
			runErr = err
		}
		fmt.Fprintln(os.Stderr, "\n"+strings.Repeat("=", 60))
		w.Summary(os.Stderr, f.out)
		if ss, ok := src.(capture.StatsSource); ok {
			if s := ss.Stats(); s != "" {
				fmt.Fprintf(os.Stderr, "   %-26s%s\n", "Capture driver:", s)
			}
		}
		return runErr
	},
}

func describeRotation(r rotateFlags) string {
	var p []string
	if r.size != "" {
		p = append(p, "cada "+r.size)
	}
	if r.every > 0 {
		p = append(p, "cada "+r.every.String())
	}
	if r.keep != "" {
		p = append(p, "conservar "+r.keep)
	}
	if r.maxFiles > 0 {
		p = append(p, fmt.Sprintf("máx. %d ficheros", r.maxFiles))
	}
	if r.maxDisk != "" {
		p = append(p, "máx. "+r.maxDisk)
	}
	if len(p) == 0 {
		return "ninguna"
	}
	return strings.Join(p, ", ")
}

func init() {
	rootCmd.AddCommand(recordCmd)
	f := recordCmd.Flags()
	r := &recFlags
	f.StringVar(&r.ip, "ip", "", "IP local de la interfaz a escuchar")
	f.StringVarP(&r.iface, "iface", "i", "", "Nombre de la interfaz de captura (alternativa a --ip)")
	f.StringVarP(&r.read, "read", "r", "", "Re-grabar un fichero pcap/pcapng existente en lugar de capturar en vivo")
	f.StringVarP(&r.ports, "port", "p", "2404,502", "Puertos TCP/UDP a grabar separados por comas, o 'all'")
	f.StringVar(&r.targets, "target", "", "Grabar solo el tráfico de/hacia estas IP (separadas por comas)")
	f.StringVar(&r.bpf, "bpf", "", "Expresión BPF adicional")
	f.IntVar(&r.snaplen, "snaplen", 65535, "Bytes máximos capturados por paquete")
	f.StringVarP(&r.out, "out", "o", "captures", "Directorio de salida")
	f.StringVar(&r.prefix, "prefix", "capture", "Prefijo de los ficheros (prefijo-AAAAMMDDTHHMMSSZ.pcap)")
	f.DurationVar(&r.status, "status", time.Minute, "Mostrar el progreso con esta frecuencia (0 = nunca)")
	r.rot.register(f, "100MB", time.Hour)
}
