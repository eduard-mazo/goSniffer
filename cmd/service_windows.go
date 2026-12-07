//go:build windows

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// runAsServiceIfNeeded ejecuta el comando bajo el Service Control Manager si
// el proceso lo ha lanzado Windows como servicio. Devuelve false en consola.
func runAsServiceIfNeeded() bool {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false
	}
	name, logPath, workdir, command := parseServiceArgs(os.Args[1:])
	if workdir != "" {
		_ = os.MkdirAll(workdir, 0o755)
		_ = os.Chdir(workdir)
	}
	if logPath != "" {
		if f := openServiceLog(logPath); f != nil {
			os.Stdout, os.Stderr = f, f
			defer f.Close()
		}
	}
	fmt.Fprintf(os.Stderr, "\n===== %s servicio %s arrancado: %s\n", time.Now().Format(time.RFC3339), name, strings.Join(command, " "))
	if err := svc.Run(name, &serviceHandler{args: command}); err != nil {
		fmt.Fprintf(os.Stderr, "error del servicio: %v\n", err)
		os.Exit(1)
	}
	return true
}

func openServiceLog(path string) *os.File {
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if st, err := os.Stat(path); err == nil && st.Size() > maxLogSize {
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil
	}
	return f
}

type serviceHandler struct{ args []string }

// Execute implementa svc.Handler: ejecuta el comando y lo cancela (cierre
// limpio de ficheros) cuando Windows pide parar o se apaga el equipo.
func (h *serviceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		rootCmd.SetArgs(h.args)
		done <- rootCmd.ExecuteContext(ctx)
	}()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			// El comando terminó solo: un error hace que Windows aplique las
			// acciones de recuperación (reinicio).
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s el comando terminó con error: %v\n", time.Now().Format(time.RFC3339), err)
				return true, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				cancel()
				select {
				case <-done:
				case <-time.After(25 * time.Second):
					fmt.Fprintln(os.Stderr, "parada forzada: el comando no terminó en 25 s")
				}
				fmt.Fprintf(os.Stderr, "===== %s servicio detenido\n", time.Now().Format(time.RFC3339))
				return false, 0
			}
		}
	}
}

func connect() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, errors.New("acceso denegado: ejecute la consola como Administrador")
		}
		return nil, err
	}
	return m, nil
}

func serviceInstall(name string, command []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return err
	}
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(name); err == nil {
		s.Close()
		return fmt.Errorf("el servicio %q ya existe (use 'service uninstall %s' primero)", name, name)
	}
	cfg := mgr.Config{
		DisplayName:      svcOpts.display,
		Description:      svcOpts.description,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
	}
	if cfg.DisplayName == "" {
		cfg.DisplayName = name
	}
	if cfg.Description == "" {
		cfg.Description = "goSniffer: " + strings.Join(command, " ")
	}
	if svcOpts.manual {
		cfg.StartType, cfg.DelayedAutoStart = mgr.StartManual, false
	}
	// Que Npcap esté arrancado antes que nosotros.
	if s, err := m.OpenService("npcap"); err == nil {
		s.Close()
		cfg.Dependencies = []string{"npcap"}
	} else {
		fmt.Fprintln(os.Stderr, "⚠ no se encontró el servicio 'npcap': ¿está instalado Npcap? (https://npcap.com)")
	}
	args := append([]string{argService, name, argLog, svcOpts.log, argWorkdir, svcOpts.workdir}, command...)
	s, err := m.CreateService(name, exe, cfg, args...)
	if err != nil {
		return fmt.Errorf("no se pudo crear el servicio: %w", err)
	}
	defer s.Close()
	recovery := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Minute},
	}
	if err := s.SetRecoveryActions(recovery, 24*3600); err != nil {
		fmt.Fprintf(os.Stderr, "⚠ no se pudieron fijar las acciones de recuperación: %v\n", err)
	}
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	fmt.Printf("✅ Servicio %q instalado\n   Programa: %s\n   Comando:  %s\n   Carpeta:  %s\n   Log:      %s\n",
		name, exe, strings.Join(command, " "), svcOpts.workdir, svcOpts.log)
	if svcOpts.start {
		if err := s.Start(); err != nil {
			return fmt.Errorf("instalado, pero no arrancó: %w", err)
		}
		fmt.Println("🚀 Arrancado")
	}
	return nil
}

func withService(name string, f func(*mgr.Service) error) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("servicio %q: %w", name, err)
	}
	defer s.Close()
	return f(s)
}

func stopAndWait(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return err
	}
	for range 60 {
		time.Sleep(500 * time.Millisecond)
		if st, err = s.Query(); err != nil || st.State == svc.Stopped {
			return err
		}
	}
	return errors.New("el servicio no se detuvo en 30 s")
}

func serviceUninstall(name string) error {
	return withService(name, func(s *mgr.Service) error {
		if err := stopAndWait(s); err != nil {
			return err
		}
		if err := s.Delete(); err != nil {
			return err
		}
		fmt.Printf("🗑  Servicio %q eliminado (los ficheros grabados se conservan)\n", name)
		return nil
	})
}

func serviceStart(name string) error {
	return withService(name, func(s *mgr.Service) error {
		if err := s.Start(); err != nil {
			return err
		}
		fmt.Printf("🚀 Servicio %q arrancado\n", name)
		return nil
	})
}

func serviceStop(name string) error {
	return withService(name, func(s *mgr.Service) error {
		if err := stopAndWait(s); err != nil {
			return err
		}
		fmt.Printf("⏹  Servicio %q detenido\n", name)
		return nil
	})
}

var stateNames = map[svc.State]string{
	svc.Stopped: "detenido", svc.StartPending: "arrancando", svc.StopPending: "deteniéndose",
	svc.Running: "en ejecución", svc.ContinuePending: "reanudando", svc.PausePending: "pausando", svc.Paused: "en pausa",
}

func serviceStatus(name string) error {
	return withService(name, func(s *mgr.Service) error {
		st, err := s.Query()
		if err != nil {
			return err
		}
		cfg, err := s.Config()
		if err != nil {
			return err
		}
		start := "manual"
		if cfg.StartType == mgr.StartAutomatic {
			start = "automático"
			if cfg.DelayedAutoStart {
				start += " (retrasado)"
			}
		}
		fmt.Printf("Servicio:  %s (%s)\nEstado:    %s\nArranque:  %s\nComando:   %s\n", name, cfg.DisplayName, stateNames[st.State], start, cfg.BinaryPathName)
		return nil
	})
}

// setupConsole pone la consola en UTF-8 para que se vean bien los acentos,
// flechas y símbolos; devuelve la función que restaura la página de códigos.
func setupConsole() (restore func()) {
	old, err := windows.GetConsoleOutputCP()
	if err != nil || old == 65001 {
		return func() {}
	}
	if windows.SetConsoleOutputCP(65001) != nil {
		return func() {}
	}
	return func() { _ = windows.SetConsoleOutputCP(old) }
}
