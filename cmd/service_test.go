package cmd

import (
	"strings"
	"testing"
)

func TestParseServiceArgs(t *testing.T) {
	name, log, wd, rest := parseServiceArgs([]string{"--service", "gs", "--log", `C:\l.log`, "--workdir", `C:\gs`,
		"record", "--iface", "Ethernet 2"})
	if name != "gs" || log != `C:\l.log` || wd != `C:\gs` || strings.Join(rest, "|") != "record|--iface|Ethernet 2" {
		t.Fatalf("got %q %q %q %q", name, log, wd, rest)
	}
}

func TestServiceInstallValidatesCommand(t *testing.T) {
	for _, args := range [][]string{
		{"service", "install", "gs", "--", "bogus"},
		{"service", "install", "gs", "--", "service", "start", "x"},
		{"service", "install", "gs", "--start"},
		{"service", "install", "--start", "gs", "record"},
	} {
		rootCmd.SetArgs(args)
		err := rootCmd.Execute()
		if err == nil || strings.Contains(err.Error(), "solo están disponibles en Windows") {
			t.Errorf("%v: expected a validation error, got %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"service", "install", "gs", "--start", "--", "record", "--iface", "Ethernet 2"},
		{"service", "install", "gs", "--log", `C:\gs.log`, "sniff", "iec104", "--iface", "Ethernet 2", "--quiet"},
	} {
		rootCmd.SetArgs(args)
		if err := rootCmd.Execute(); err == nil || !strings.Contains(err.Error(), "solo están disponibles en Windows") {
			t.Errorf("%v: valid command must reach the platform step: %v", args, err)
		}
	}
	if svcOpts.log != `C:\gs.log` {
		t.Errorf("--log not parsed: %q", svcOpts.log)
	}
}
