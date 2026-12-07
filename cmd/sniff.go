package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"iec104sniffer/internal/capture"
	"iec104sniffer/internal/capture/live"
	"iec104sniffer/internal/process"
	"iec104sniffer/internal/recorder"
	"iec104sniffer/internal/rotate"
)

// sniffCmd representa el comando padre para las funcionalidades de sniffing
var sniffCmd = &cobra.Command{
	Use:   "sniff",
	Short: "Captura y decodifica protocolos industriales (iec104, modbus)",
	Long: `Colección de herramientas para analizar protocolos industriales sobre TCP/IP.
Usa los subcomandos 'iec104' o 'modbus' para iniciar.

La captura puede ser en vivo (--ip o --iface) o desde un fichero pcap/pcapng (--read).`,
}

func init() {
	rootCmd.AddCommand(sniffCmd)
}

// captureFlags son las opciones comunes a todos los protocolos.
type captureFlags struct {
	ip       string
	iface    string
	read     string
	ports    string
	targets  string
	bpf      string
	snaplen  int
	udp      bool          // solo Modbus (--udp)
	hold     time.Duration // espera máxima por segmentos TCP desordenados
	raw      bool
	compact  bool
	showAcks bool
	quiet    bool

	// Grabación y exportación (ver README, "Recording in production").
	write       string        // directorio para la captura en bruto (pcap rotados)
	json        string        // fichero JSON Lines de valores de proceso
	points      string        // tabla de puntos CSV
	pointsEvery time.Duration // reescritura periódica de la tabla
	signals     string        // mapa de señales CSV
	rot         rotateFlags
}

// rotateFlags son las opciones de rotación y retención de ficheros.
type rotateFlags struct {
	size     string
	every    time.Duration
	keep     string
	maxFiles int
	maxDisk  string
}

func (r *rotateFlags) register(f interface {
	StringVar(*string, string, string, string)
	DurationVar(*time.Duration, string, time.Duration, string)
	IntVar(*int, string, int, string)
}, defSize string, defEvery time.Duration) {
	f.StringVar(&r.size, "rotate-size", defSize, "Empezar un fichero nuevo al alcanzar este tamaño (ej.: 100MB; vacío = sin límite)")
	f.DurationVar(&r.every, "rotate-every", defEvery, "Empezar un fichero nuevo en cada múltiplo de este intervalo (ej.: 1h; 0 = nunca)")
	f.StringVar(&r.keep, "keep", "", "Borrar ficheros más antiguos que esto (ej.: 7d, 12h; vacío = conservar)")
	f.IntVar(&r.maxFiles, "max-files", 0, "Conservar como mucho este número de ficheros (0 = sin límite)")
	f.StringVar(&r.maxDisk, "max-disk", "", "Conservar como mucho este espacio en total (ej.: 20GB; vacío = sin límite)")
}

func (r *rotateFlags) options(dir, prefix, ext string) (rotate.Options, error) {
	size, err := rotate.ParseSize(r.size)
	if err != nil {
		return rotate.Options{}, fmt.Errorf("--rotate-size: %w", err)
	}
	keep, err := rotate.ParseAge(r.keep)
	if err != nil {
		return rotate.Options{}, fmt.Errorf("--keep: %w", err)
	}
	disk, err := rotate.ParseSize(r.maxDisk)
	if err != nil {
		return rotate.Options{}, fmt.Errorf("--max-disk: %w", err)
	}
	if r.every < 0 || r.maxFiles < 0 {
		return rotate.Options{}, errors.New("--rotate-every y --max-files no pueden ser negativos")
	}
	return rotate.Options{Dir: dir, Prefix: prefix, Ext: ext, MaxSize: size, Every: r.every,
		KeepAge: keep, MaxFiles: r.maxFiles, MaxBytes: disk}, nil
}

func (c *captureFlags) register(cmd *cobra.Command, defaultPort int) {
	f := cmd.Flags()
	f.StringVar(&c.ip, "ip", "", "IP local de la interfaz a escuchar (selecciona la interfaz y marca TX/RX)")
	f.StringVarP(&c.iface, "iface", "i", "", "Nombre de la interfaz de captura (alternativa a --ip)")
	f.StringVarP(&c.read, "read", "r", "", "Leer paquetes de un fichero pcap/pcapng en lugar de capturar en vivo")
	f.StringVarP(&c.ports, "port", "p", strconv.Itoa(defaultPort), "Puerto(s) TCP del servidor separados por comas")
	f.StringVar(&c.targets, "target", "", "IP(s) del equipo remoto para filtrar tráfico, separadas por comas")
	f.StringVar(&c.bpf, "bpf", "", "Expresión BPF adicional (solo captura en vivo)")
	f.IntVar(&c.snaplen, "snaplen", 65535, "Bytes máximos capturados por paquete")
	f.DurationVar(&c.hold, "reorder-hold", 500*time.Millisecond, "Espera máxima por un segmento TCP desordenado antes de declarar pérdida (0 = sin reordenación)")
	f.BoolVar(&c.raw, "raw", false, "Mostrar la trama completa en hexadecimal")
	f.BoolVarP(&c.compact, "compact", "c", false, "Salida compacta: una línea por trama más sus valores")
	f.BoolVar(&c.showAcks, "show-acks", false, "Mostrar también los ACK TCP sin datos")
	f.BoolVarP(&c.quiet, "quiet", "q", false, "No mostrar las tramas, solo el resumen final (útil como servicio con --json/--points-out)")
	f.StringVarP(&c.write, "write", "w", "", "Grabar además los paquetes en bruto (pcap rotados) en este directorio")
	f.StringVar(&c.json, "json", "", "Registrar cada valor de proceso en este fichero JSON Lines (rota con --rotate-*)")
	f.StringVar(&c.points, "points-out", "", "Escribir la tabla de puntos (último valor, mín/máx, cambios...) en este CSV")
	f.DurationVar(&c.pointsEvery, "points-every", 30*time.Second, "Reescribir la tabla de puntos con esta frecuencia (0 = solo al final)")
	f.StringVar(&c.signals, "signals", "", "Mapa de señales CSV: nombres, unidades, escalado y tipos de dato")
	c.rot.register(f, "", 0)
}

// store crea el destino de los valores de proceso, o nil si no se pidió nada.
func (c *captureFlags) store() (*process.Store, error) {
	if c.json == "" && c.points == "" && c.signals == "" {
		return nil, nil
	}
	o := process.Options{PointsPath: c.points, PointsEvery: c.pointsEvery}
	if c.signals != "" {
		sigs, err := process.LoadSignals(c.signals)
		if err != nil {
			return nil, fmt.Errorf("--signals: %w", err)
		}
		o.Signals = sigs
		fmt.Fprintf(os.Stderr, "🏷  %d señales cargadas de %s\n", sigs.Len(), c.signals)
	}
	if c.json != "" {
		ext := filepath.Ext(c.json)
		if ext == "" {
			ext = ".jsonl"
		}
		ro, err := c.rot.options(filepath.Dir(c.json), strings.TrimSuffix(filepath.Base(c.json), filepath.Ext(c.json)), ext)
		if err != nil {
			return nil, err
		}
		o.JSON = &ro
	}
	return process.NewStore(o)
}

// pickDevice elige la interfaz por --iface (nombre, nombre de Windows o
// fragmento de la descripción) o, si no se dio, por la IP local.
func pickDevice(iface string, localIP netip.Addr) (string, error) {
	if iface != "" {
		return live.ResolveDevice(iface)
	}
	if !localIP.IsValid() {
		return "", errors.New("debe especificar --ip, --iface o --read")
	}
	return live.FindInterfaceByIP(localIP)
}

func parsePorts(s string) ([]uint16, error) {
	var out []uint16
	for p := range strings.SplitSeq(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("puerto no válido %q", p)
		}
		out = append(out, uint16(n))
	}
	if len(out) == 0 {
		return nil, errors.New("debe indicar al menos un puerto")
	}
	return out, nil
}

func parseAddrs(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	for p := range strings.SplitSeq(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		a, err := netip.ParseAddr(p)
		if err != nil {
			return nil, fmt.Errorf("IP no válida %q", p)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// run abre la fuente, crea el decodificador con newProto (que recibe el
// escritor de salida), ejecuta el motor y muestra el resumen.
func (c *captureFlags) run(ctx context.Context, newProto func(w io.Writer, st *process.Store) capture.Protocol) error {
	ports, err := parsePorts(c.ports)
	if err != nil {
		return err
	}
	targets, err := parseAddrs(c.targets)
	if err != nil {
		return err
	}
	var localIP netip.Addr
	if c.ip != "" {
		if localIP, err = netip.ParseAddr(c.ip); err != nil {
			return fmt.Errorf("IP local no válida %q", c.ip)
		}
		localIP = localIP.Unmap()
	}

	st, err := c.store()
	if err != nil {
		return err
	}
	out := bufio.NewWriterSize(os.Stdout, 64<<10)
	defer out.Flush()
	var frames io.Writer = out
	if c.quiet {
		frames = io.Discard
	}
	proto := newProto(frames, st)

	var src capture.Source
	isLive := c.read == ""
	if !isLive {
		if src, err = capture.OpenFile(c.read); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "📂 Leyendo %s (%s, puertos %s)\n", c.read, proto.Name(), c.ports)
	} else {
		dev, err := pickDevice(c.iface, localIP)
		if err != nil {
			return err
		}
		withVLAN, plain := capture.BuildBPF(c.udp, ports, targets, c.bpf)
		ls, applied, err := live.Open(live.Options{Device: dev, Snaplen: c.snaplen, Filters: []string{withVLAN, plain}})
		if err != nil {
			return fmt.Errorf("no se pudo abrir la interfaz %s: %w", dev, err)
		}
		src = ls
		fmt.Fprintf(os.Stderr, "✅ Interfaz: %s", dev)
		if localIP.IsValid() {
			fmt.Fprintf(os.Stderr, " (IP %s)", localIP)
		}
		fmt.Fprintf(os.Stderr, "\n🚀 Escuchando %s | BPF: %s\nPresione Ctrl+C para detener.\n", proto.Name(), applied)
	}
	defer src.Close()

	var rec *recorder.Writer
	if c.write != "" {
		ro, err := c.rot.options(c.write, "capture", ".pcap")
		if err != nil {
			return err
		}
		if rec, err = recorder.NewWriter(ro, src.LinkType(), c.snaplen); err != nil {
			return err
		}
		defer rec.Close()
		src = recorder.Tee(src, rec)
		fmt.Fprintf(os.Stderr, "💾 Grabando paquetes en bruto en %s\n", c.write)
	}

	hold := c.hold
	if hold <= 0 {
		hold = -1 // desactivado
	}
	cfg := capture.Config{
		UDP:         c.udp,
		ReorderHold: hold,
		Ports:       ports,
		Targets:     targets,
		LocalIP:     localIP,
		ShowAcks:    c.showAcks,
		Raw:         c.raw,
		Out:         frames,
		SummaryOut:  out,
	}
	if isLive {
		flushStore := recorder.Ticker(time.Second, st.Flush)
		cfg.Flush = func() {
			out.Flush()
			flushStore()
		}
	}
	engine := capture.NewEngine(cfg, proto)

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	runErr := engine.Run(ctx, src)
	engine.Finish(src)
	if st != nil {
		if err := st.Close(); err != nil && runErr == nil {
			runErr = fmt.Errorf("valores de proceso: %w", err)
		}
		st.Summary(out)
	}
	if rec != nil {
		if tee, ok := src.(*recorder.TeeSource); ok && tee.Err != nil && runErr == nil {
			runErr = fmt.Errorf("grabación: %w", tee.Err)
		}
		if err := rec.Close(); err != nil && runErr == nil {
			runErr = fmt.Errorf("grabación: %w", err)
		}
		rec.Summary(out, c.write)
	}
	return runErr
}
