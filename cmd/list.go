package cmd

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"

	"iec104sniffer/internal/capture/live"
)

var listCmd = &cobra.Command{
	Use:   "list-interfaces",
	Short: "Lista interfaces de red disponibles",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		devs, err := live.Devices()
		if err != nil {
			return err
		}
		if len(devs) == 0 {
			if runtime.GOOS == "windows" {
				fmt.Println("No se encontraron interfaces: ¿está instalado Npcap y se ejecuta como Administrador?")
			} else {
				fmt.Println("No se encontraron interfaces (¿permisos insuficientes? pruebe con sudo)")
			}
			return nil
		}
		for _, d := range devs {
			fmt.Printf("→ Nombre: %s\n", d.Name)
			if d.Friendly != "" {
				fmt.Printf("  Windows: %s\n", d.Friendly)
			}
			if d.Description != "" {
				fmt.Printf("  Descripción: %s\n", d.Description)
			}
			for _, addr := range d.Addresses {
				fmt.Printf("  IP: %s\n", addr.IP)
			}
			fmt.Println()
		}
		fmt.Println("Use --iface con el nombre, el nombre de Windows (\"Ethernet 2\") o un fragmento único de la")
		fmt.Println("descripción, o --ip <IP> si la interfaz tiene dirección.")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(listCmd)
}
