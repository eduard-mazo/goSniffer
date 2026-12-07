package cmd

import "testing"

func TestUISchema(t *testing.T) {
	byPath := map[string]map[string]string{}
	for _, c := range uiSchema() {
		defs := map[string]string{}
		for _, f := range c.Flags {
			if f.Name == "help" {
				t.Errorf("%s: la ayuda no es una opción del formulario", c.Path)
			}
			defs[f.Name] = f.Default
		}
		byPath[c.Path] = defs
	}
	for _, p := range []string{"sniff iec104", "sniff modbus", "record", "list-interfaces", "service install", "service status"} {
		if _, ok := byPath[p]; !ok {
			t.Errorf("falta %q en el esquema", p)
		}
	}
	checks := []struct{ path, flag, def string }{
		{"sniff iec104", "port", "2404"},
		{"sniff iec104", "ioa-size", "3"},
		{"sniff modbus", "float32", "cdab"},
		{"sniff modbus", "udp", "false"},
		{"record", "port", "2404,502"},
		{"record", "rotate-size", "100MB"},
		{"service install", "start", "false"},
	}
	for _, c := range checks {
		if got, ok := byPath[c.path][c.flag]; !ok || got != c.def {
			t.Errorf("%s --%s: default %q (existe: %v), quiero %q", c.path, c.flag, got, ok, c.def)
		}
	}
}

func TestUIAllowed(t *testing.T) {
	for _, a := range [][]string{
		{"sniff", "iec104", "--read", "x.pcap"},
		{"sniff", "modbus", "--iface", "Ethernet 2", "--rtu"},
		{"record", "--out", "pcap"},
		{"list-interfaces"},
		{"service", "install", "gs", "--start", "--", "record", "--iface", "Ethernet 2"},
		{"service", "status", "gs"},
	} {
		if err := uiAllowed(a); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}
	for _, a := range [][]string{
		{}, {"ui"}, {"ui", "--listen", "0.0.0.0:1"}, {"sniff"}, {"service"}, {"bogus"}, {"--help"},
	} {
		if err := uiAllowed(a); err == nil {
			t.Errorf("%v: debía rechazarse", a)
		}
	}
}
