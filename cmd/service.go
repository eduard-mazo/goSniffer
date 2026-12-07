package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

// Opciones de 'service install'.
var svcOpts struct {
	display     string
	description string
	log         string
	workdir     string
	manual      bool
	start       bool
}

var serviceCmd = &cobra.Command{
	Use:   "service",
	Short: "Instala y controla goSniffer como servicio de Windows",
	Long: `Registra cualquier comando de goSniffer (record, sniff iec104, sniff modbus)
como servicio de Windows: arranca con el equipo, se reinicia si falla y se
detiene limpiamente (cierra y vuelca los ficheros) al parar el servicio o
apagar el equipo. Requiere una consola de Administrador.

La salida del comando (progreso, resúmenes, errores) va a un fichero de log,
por defecto %ProgramData%\goSniffer\logs\<nombre>.log. Las rutas relativas
del comando se resuelven desde el directorio de trabajo, por defecto
%ProgramData%\goSniffer.

En Linux use las unidades systemd de deploy/.`,
}

var serviceInstallCmd = &cobra.Command{
	Use:   "install <nombre> [opciones] [--] <comando> [opciones del comando]",
	Short: "Registra un comando como servicio de Windows (arranque automático)",
	Long: `Registra un comando como servicio de Windows. Las opciones de 'install' van
entre el nombre y el comando; todo lo que sigue al comando (record, sniff ...)
se pasa tal cual al servicio. El "--" antes del comando es opcional.`,
	Example: `  104Scan.exe service install goSniffer-record --start -- record --iface "Ethernet 2" --out pcap --rotate-size 100MB --rotate-every 1h --keep 14d --max-disk 50GB
  104Scan.exe service install goSniffer-iec104 --start sniff iec104 --iface "Ethernet 2" --quiet --signals signals.csv --json values\iec104.jsonl --rotate-every 24h --keep 90d --points-out points-iec104.csv`,
	// Las opciones del comando del servicio no son de 'install': se analizan a mano.
	DisableFlagParsing: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
			return cmd.Help()
		}
		if len(args) < 2 || strings.HasPrefix(args[0], "-") {
			return errors.New("uso: service install <nombre> [opciones] [--] <comando> [opciones del comando]")
		}
		name := args[0]
		fs := cmd.Flags()
		fs.SetInterspersed(false) // parar en el primer argumento que no sea opción (el comando)
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		command := fs.Args()
		if len(command) == 0 {
			return errors.New("falta el comando del servicio (record, sniff iec104 o sniff modbus)")
		}
		if c, _, err := rootCmd.Find(command); err != nil || c == rootCmd || c == serviceCmd || c.Parent() == serviceCmd || c == listCmd {
			return fmt.Errorf("comando no válido para un servicio: %q (use record, sniff iec104 o sniff modbus)", strings.Join(command, " "))
		}
		cmd.SilenceUsage = true
		base := programData()
		if svcOpts.workdir == "" {
			svcOpts.workdir = base
		}
		if svcOpts.log == "" {
			svcOpts.log = filepath.Join(base, "logs", name+".log")
		}
		return serviceInstall(name, command)
	},
}

var serviceUninstallCmd = &cobra.Command{
	Use:   "uninstall <nombre>",
	Short: "Detiene y elimina el servicio",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		return serviceUninstall(args[0])
	},
}

var serviceStartCmd = &cobra.Command{
	Use:   "start <nombre>",
	Short: "Arranca el servicio",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		return serviceStart(args[0])
	},
}

var serviceStopCmd = &cobra.Command{
	Use:   "stop <nombre>",
	Short: "Detiene el servicio (cierra los ficheros limpiamente)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		return serviceStop(args[0])
	},
}

var serviceStatusCmd = &cobra.Command{
	Use:   "status <nombre>",
	Short: "Muestra el estado y la línea de comandos del servicio",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		return serviceStatus(args[0])
	},
}

// Argumentos internos con los que el servicio arranca el binario:
//
//	104Scan.exe --service <nombre> --log <fichero> --workdir <dir> <comando...>
const (
	argService = "--service"
	argLog     = "--log"
	argWorkdir = "--workdir"
	maxLogSize = 20 << 20 // al arrancar, el log se rota si supera este tamaño
)

func parseServiceArgs(a []string) (name, logPath, workdir string, rest []string) {
	for len(a) >= 2 {
		switch a[0] {
		case argService:
			name = a[1]
		case argLog:
			logPath = a[1]
		case argWorkdir:
			workdir = a[1]
		default:
			return name, logPath, workdir, a
		}
		a = a[2:]
	}
	return name, logPath, workdir, a
}

// programData es la carpeta de datos de goSniffer (%ProgramData%\goSniffer).
func programData() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "goSniffer")
}

func init() {
	rootCmd.AddCommand(serviceCmd)
	serviceCmd.AddCommand(serviceInstallCmd, serviceUninstallCmd, serviceStartCmd, serviceStopCmd, serviceStatusCmd)
	f := serviceInstallCmd.Flags()
	f.StringVar(&svcOpts.display, "display-name", "", "Nombre visible en services.msc (por defecto, el nombre)")
	f.StringVar(&svcOpts.description, "description", "", "Descripción del servicio")
	f.StringVar(&svcOpts.log, "log", "", `Fichero de log (por defecto %ProgramData%\goSniffer\logs\<nombre>.log)`)
	f.StringVar(&svcOpts.workdir, "workdir", "", `Directorio de trabajo para rutas relativas (por defecto %ProgramData%\goSniffer)`)
	f.BoolVar(&svcOpts.manual, "manual", false, "Arranque manual en lugar de automático")
	f.BoolVar(&svcOpts.start, "start", false, "Arrancar el servicio tras instalarlo")
}
