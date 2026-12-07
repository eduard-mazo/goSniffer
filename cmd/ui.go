package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"iec104sniffer/internal/capture/live"
	"iec104sniffer/internal/guard"
	"iec104sniffer/internal/webui"
)

var uiOpts struct {
	listen   string
	open     bool
	settings string
	token    string
}

var uiCmd = &cobra.Command{
	Use:   "ui",
	Short: "Abre la interfaz web: todos los comandos con filtros, salida en directo y ajustes",
	Long: `Sirve una interfaz web embebida (no necesita Internet ni instalar nada) desde
la que se lanzan sniff iec104, sniff modbus, record y los servicios de Windows
con formularios, se ve la salida en directo con búsqueda y la tabla de puntos,
y se guardan preajustes y valores por defecto.

Cada ejecución es un proceso de este mismo binario: la interfaz muestra la
línea de comandos exacta, que sirve tal cual en una consola o en un servicio.

Por defecto solo escucha en este equipo (127.0.0.1). Si se escucha en otra
dirección se exige una clave de acceso, que se muestra al arrancar.`,
	Example: `  Sniffer ui
  Sniffer ui --listen 127.0.0.1:9000 --open=false
  Sniffer ui --listen 0.0.0.0:8104          # acceso desde la red, con clave`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		return runUI(cmd.Context(), guardArgs(cmd))
	},
}

func init() {
	rootCmd.AddCommand(uiCmd)
	f := uiCmd.Flags()
	f.StringVar(&uiOpts.listen, "listen", "127.0.0.1:8104", "Dirección y puerto donde escuchar")
	f.BoolVar(&uiOpts.open, "open", true, "Abrir el navegador al arrancar")
	f.StringVar(&uiOpts.settings, "settings", "", "Fichero de ajustes (por defecto, en la carpeta de configuración del usuario)")
	f.StringVar(&uiOpts.token, "token", "", "Clave de acceso (por defecto, una aleatoria si se escucha fuera de este equipo)")
}

// uiCommands son los comandos que la interfaz puede lanzar.
func uiCommands() []*cobra.Command {
	return []*cobra.Command{iec104Cmd, modbusCmd, recordCmd, listCmd,
		serviceInstallCmd, serviceUninstallCmd, serviceStartCmd, serviceStopCmd, serviceStatusCmd}
}

func commandPath(c *cobra.Command) string {
	return strings.TrimPrefix(c.CommandPath(), rootCmd.Name()+" ")
}

// uiSchema describe los comandos y sus opciones tal como los define cobra,
// para que la interfaz nunca se desfase de la CLI.
func uiSchema() []webui.Command {
	var out []webui.Command
	for _, c := range uiCommands() {
		wc := webui.Command{Path: commandPath(c), Short: c.Short, Flags: []webui.Flag{}}
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if f.Hidden || f.Name == "help" || guardFlags[f.Name] {
				return
			}
			wc.Flags = append(wc.Flags, webui.Flag{Name: f.Name, Short: f.Shorthand, Type: f.Value.Type(),
				Default: f.DefValue, Usage: f.Usage})
		})
		out = append(out, wc)
	}
	return out
}

// uiAllowed comprueba que args empieza por uno de los comandos de uiCommands.
func uiAllowed(args []string) error {
	if len(args) == 0 {
		return errors.New("falta el comando")
	}
	c, _, err := rootCmd.Find(args)
	if err == nil {
		for _, ok := range uiCommands() {
			if c == ok {
				return nil
			}
		}
	}
	return fmt.Errorf("la interfaz no puede lanzar %q", strings.Join(args, " "))
}

func uiInterfaces() ([]webui.Interface, error) {
	devs, err := live.Devices()
	if err != nil {
		return nil, err
	}
	out := make([]webui.Interface, 0, len(devs))
	for _, d := range devs {
		wi := webui.Interface{Name: d.Name, Friendly: d.Friendly, Description: d.Description}
		for _, a := range d.Addresses {
			wi.Addresses = append(wi.Addresses, a.IP.String())
		}
		out = append(out, wi)
	}
	return out, nil
}

func defaultSettingsPath() string {
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "goSniffer", "ui-settings.json")
	}
	return "goSniffer-ui-settings.json"
}

func runUI(ctx context.Context, extraArgs []string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("no se encuentra el ejecutable: %w", err)
	}
	host, _, err := net.SplitHostPort(uiOpts.listen)
	if err != nil {
		return fmt.Errorf("--listen: %w", err)
	}
	ip := net.ParseIP(host)
	loopback := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
	token := uiOpts.token
	if token == "" && !loopback {
		var b [16]byte
		_, _ = rand.Read(b[:])
		token = hex.EncodeToString(b[:])
	}
	settings := uiOpts.settings
	if settings == "" {
		settings = defaultSettingsPath()
	}
	var health interface{ Status() guard.Status } // nil si no hay vigía (nunca un puntero nil)
	if activeGuard != nil {
		health = activeGuard
	}
	srv, err := webui.New(webui.Options{
		Exe:        exe,
		ExeName:    filepath.Base(exe),
		Settings:   settings,
		Token:      token,
		Commands:   uiSchema(),
		Allowed:    uiAllowed,
		Interfaces: uiInterfaces,
		GOOS:       runtime.GOOS,
		Loopback:   loopback,
		Guard:      health,
		ExtraArgs:  extraArgs,
		Limits:     guardSummary(),
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", uiOpts.listen)
	if err != nil {
		return fmt.Errorf("no se pudo escuchar en %s: %w", uiOpts.listen, err)
	}
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second}

	urlHost := ln.Addr().String()
	if ip != nil && ip.IsUnspecified() {
		_, port, _ := net.SplitHostPort(urlHost)
		urlHost = net.JoinHostPort("localhost", port)
	}
	url := "http://" + urlHost + "/"
	if token != "" {
		url += "#token=" + token
	}
	fmt.Fprintf(os.Stderr, "🖥  Interfaz web en %s\n⚙  Ajustes: %s\nPresione Ctrl+C para detener (también detiene lo que se haya lanzado desde la interfaz).\n", url, settings)
	if !loopback {
		fmt.Fprintln(os.Stderr, "⚠  Escuchando fuera de este equipo: cualquiera con la clave puede capturar e instalar servicios.")
	}
	if uiOpts.open {
		openBrowser(url)
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if activeGuard != nil {
		go activeGuard.Watch(ctx, srv.GuardUpdate)
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		srv.Shutdown()
		return err
	case <-ctx.Done():
	}
	fmt.Fprintln(os.Stderr, "\nDeteniendo las ejecuciones en marcha…")
	srv.Shutdown()
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
	return nil
}

func openBrowser(url string) {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		c = exec.Command("open", url)
	default:
		c = exec.Command("xdg-open", url)
	}
	if err := c.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "No se pudo abrir el navegador (%v): abra %s a mano.\n", err, url)
		return
	}
	go func() { _ = c.Wait() }()
}
