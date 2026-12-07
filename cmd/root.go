package cmd

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/spf13/cobra"

	"iec104sniffer/internal/guard"
	"iec104sniffer/internal/webui"
)

var rootCmd = &cobra.Command{
	Use:   "Sniffer",
	Short: "Sniffer IEC 60870-5-104 & Modbus CLI",
	Long: `Sniffer de protocolos industriales: IEC 60870-5-104 y Modbus/TCP.

Ejemplos:
  Sniffer ui                                       (interfaz web)
  Sniffer list-interfaces
  Sniffer sniff iec104 --ip 192.168.1.10
  Sniffer sniff modbus -r captura.pcapng --compact
  Sniffer record --iface "Ethernet 2" --out pcap --keep 14d
  Sniffer service install goSniffer-record --start -- record --iface "Ethernet 2"   (Windows)`,
}

// Execute ejecuta el comando raíz. En Windows, si el proceso lo ha lanzado
// el Service Control Manager, ejecuta el comando como servicio.
func Execute() {
	if runAsServiceIfNeeded() {
		return
	}
	restore := setupConsole()
	err := rootCmd.ExecuteContext(stopOnEOFContext())
	restore()
	if errors.Is(err, guard.ErrTripped) {
		os.Exit(guard.ExitCode)
	}
	if err != nil {
		os.Exit(1)
	}
}

// stopOnEOFContext devuelve un contexto que se cancela al cerrarse la entrada
// estándar cuando lo pide la interfaz web (webui.StopOnEOFEnv): así detiene
// un comando limpiamente, como Ctrl+C, también en Windows.
func stopOnEOFContext() context.Context {
	if os.Getenv(webui.StopOnEOFEnv) != "1" {
		return context.Background()
	}
	// En la consola de la interfaz basta el mensaje de error, sin la ayuda.
	rootCmd.SilenceUsage = true
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		cancel()
	}()
	return ctx
}
