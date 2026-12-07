package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"iec104sniffer/internal/guard"
	"iec104sniffer/internal/rotate"
)

// Protección del equipo: los comandos que corren mucho tiempo (capturas,
// grabación y la interfaz web) llevan un vigía (internal/guard) que los
// detiene limpiamente si el equipo se queda sin memoria, CPU o disco.

// Modos del vigía, en la anotación «guard» de cada comando.
const (
	guardRun = "run" // detiene el comando
	guardUI  = "ui"  // la interfaz sigue viva: detiene lo que lanzó y no deja lanzar más
)

var guardOpts struct {
	maxMem, minFreeMem, minFreeDisk string
	maxCPU                          float64
	cpus                            int
	priority                        string
}

// guardFlags son las opciones del vigía: no salen en los formularios de la
// interfaz web, que las pasa a cada ejecución tal como se arrancó «ui».
var guardFlags = map[string]bool{"max-mem": true, "min-free-mem": true, "min-free-disk": true,
	"max-cpu": true, "cpus": true, "priority": true}

var (
	activeGuard *guard.Guard
	tripMu      sync.Mutex
	tripErr     error
)

func init() {
	f := rootCmd.PersistentFlags()
	f.StringVar(&guardOpts.maxMem, "max-mem", "1GB", "Memoria máxima de goSniffer: si la pasa, se detiene (0 = sin límite)")
	f.StringVar(&guardOpts.minFreeMem, "min-free-mem", "10%", "Memoria libre mínima del equipo: por debajo, goSniffer se detiene (0 = sin límite)")
	f.Float64Var(&guardOpts.maxCPU, "max-cpu", 90, "CPU del equipo (%) que, sostenida 2 minutos, detiene goSniffer (0 = sin límite)")
	f.StringVar(&guardOpts.minFreeDisk, "min-free-disk", "5%", "Espacio libre mínimo donde se escribe: por debajo, goSniffer se detiene (0 = sin límite)")
	f.IntVar(&guardOpts.cpus, "cpus", 0, "Núcleos que puede usar goSniffer (0 = la mitad de los del equipo)")
	f.StringVar(&guardOpts.priority, "priority", "low", "Prioridad del proceso: low (cede ante el resto del equipo) o normal")
	rootCmd.PersistentPreRunE = guardPreRun
	rootCmd.PersistentPostRunE = func(*cobra.Command, []string) error { return guardTripped() }
	for _, c := range []*cobra.Command{iec104Cmd, modbusCmd, recordCmd} {
		annotate(c, guardRun)
	}
	annotate(uiCmd, guardUI)
}

func annotate(c *cobra.Command, mode string) {
	if c.Annotations == nil {
		c.Annotations = map[string]string{}
	}
	c.Annotations["guard"] = mode
}

func guardTripped() error {
	tripMu.Lock()
	defer tripMu.Unlock()
	return tripErr
}

// guardLimits lee las opciones. Las rutas de disco son las de salida del
// comando: --out, --write, --json y --points-out.
func guardLimits(cmd *cobra.Command) (guard.Limits, guard.Self, error) {
	var l guard.Limits
	var s guard.Self
	var err error
	if l.MinFreeMem, err = guard.ParseAmount(guardOpts.minFreeMem); err != nil {
		return l, s, fmt.Errorf("--min-free-mem: %w", err)
	}
	if l.MinFreeDisk, err = guard.ParseAmount(guardOpts.minFreeDisk); err != nil {
		return l, s, fmt.Errorf("--min-free-disk: %w", err)
	}
	if guardOpts.maxMem != "0" {
		if l.MaxSelfMem, err = rotate.ParseSize(guardOpts.maxMem); err != nil {
			return l, s, fmt.Errorf("--max-mem: %w", err)
		}
	}
	if guardOpts.maxCPU < 0 || guardOpts.maxCPU > 100 {
		return l, s, errors.New("--max-cpu va de 0 a 100")
	}
	switch guardOpts.priority {
	case "low", "normal":
	default:
		return l, s, fmt.Errorf("--priority: %q no vale (low o normal)", guardOpts.priority)
	}
	l.MaxCPU = guardOpts.maxCPU
	for _, name := range []string{"out", "write", "json", "points-out"} {
		if f := cmd.Flags().Lookup(name); f != nil && f.Value.String() != "" {
			l.Paths = append(l.Paths, f.Value.String())
		}
	}
	if cmd.Annotations["guard"] == guardUI {
		l.Paths = append(l.Paths, ".") // donde escriben, por defecto, las ejecuciones
	}
	s = guard.Self{CPUs: guardOpts.cpus, MaxMem: l.MaxSelfMem, LowPriority: guardOpts.priority == "low"}
	return l, s, nil
}

func guardPreRun(cmd *cobra.Command, _ []string) error {
	mode := cmd.Annotations["guard"]
	if mode == "" {
		return nil
	}
	cmd.SilenceUsage = true
	l, self, err := guardLimits(cmd)
	if err != nil {
		return err
	}
	if err := guard.Apply(self); err != nil {
		fmt.Fprintf(os.Stderr, "⚠  No se pudo bajar la prioridad: %v\n", err)
	}
	g := guard.New(l)
	activeGuard = g
	if err := g.Preflight(); err != nil {
		if mode == guardRun {
			return fmt.Errorf("no se inicia: %w", err)
		}
		fmt.Fprintf(os.Stderr, "⚠  %v: no se podrá lanzar nada hasta que se recupere.\n", err)
	}
	if mode == guardUI {
		return nil // runUI lo vigila
	}
	ctx, cancel := context.WithCancelCause(cmd.Context())
	cmd.SetContext(ctx)
	var lastWarn time.Time
	go g.Watch(ctx, func(s guard.Status) {
		switch s.State {
		case guard.Stop:
			err := fmt.Errorf("%w: %s", guard.ErrTripped, s.Reason)
			tripMu.Lock()
			tripErr = err
			tripMu.Unlock()
			fmt.Fprintf(os.Stderr, "\n🛑 Protección del equipo: %s. Se detiene goSniffer.\n", s.Reason)
			cancel(err)
		case guard.Warn:
			// un aviso cada 5 minutos como mucho
			if time.Since(lastWarn) > 5*time.Minute {
				lastWarn = time.Now()
				fmt.Fprintf(os.Stderr, "⚠  Protección del equipo: %s.\n", s.Reason)
			}
		}
	})
	return nil
}

// guardSummary describe los límites en vigor, para la interfaz web.
func guardSummary() []string {
	off := func(v string) bool { return v == "0" || v == "" }
	var out []string
	if !off(guardOpts.minFreeMem) {
		out = append(out, "Memoria libre del equipo de al menos "+guardOpts.minFreeMem)
	}
	if !off(guardOpts.maxMem) {
		out = append(out, "goSniffer usa como mucho "+guardOpts.maxMem+" por proceso")
	}
	if guardOpts.maxCPU > 0 {
		out = append(out, fmt.Sprintf("CPU del equipo por debajo del %g %% (media de 2 minutos)", guardOpts.maxCPU))
	}
	if !off(guardOpts.minFreeDisk) {
		out = append(out, "Espacio libre de al menos "+guardOpts.minFreeDisk+" donde se escribe")
	}
	cpus := guardOpts.cpus
	if cpus <= 0 {
		cpus = max(1, runtime.NumCPU()/2)
	}
	out = append(out, fmt.Sprintf("%d de %d núcleos", min(cpus, runtime.NumCPU()), runtime.NumCPU()))
	if guardOpts.priority == "low" {
		out = append(out, "Prioridad por debajo de lo normal")
	}
	return out
}

// guardArgs son las opciones del vigía que se dieron a «ui», para pasarlas a
// cada ejecución que lance.
func guardArgs(cmd *cobra.Command) []string {
	var out []string
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if guardFlags[f.Name] {
			out = append(out, "--"+f.Name+"="+f.Value.String())
		}
	})
	return out
}
