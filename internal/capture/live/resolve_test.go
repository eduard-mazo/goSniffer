package live

import (
	"strings"
	"testing"

	"github.com/google/gopacket/pcap"
)

func TestResolve(t *testing.T) {
	devs := []Device{
		{Interface: pcap.Interface{Name: `\Device\NPF_{4F3A1111-0000}`, Description: "Intel(R) I350 Gigabit Network Connection"}, Friendly: "Ethernet"},
		{Interface: pcap.Interface{Name: `\Device\NPF_{9B2C2222-0000}`, Description: "Intel(R) I350 Gigabit Network Connection #2"}, Friendly: "Ethernet 2"},
		{Interface: pcap.Interface{Name: "eth0"}},
	}
	for in, want := range map[string]string{
		"eth0":       "eth0",
		"Ethernet":   `\Device\NPF_{4F3A1111-0000}`, // nombre amigable exacto antes que fragmento
		"ethernet 2": `\Device\NPF_{9B2C2222-0000}`,
		"#2":         `\Device\NPF_{9B2C2222-0000}`,
		"{4f3a":      `\Device\NPF_{4F3A1111-0000}`,
		"wlan9":      "wlan9", // sin coincidencias: se deja a libpcap
	} {
		got, err := resolve(devs, in)
		if err != nil || got != want {
			t.Errorf("resolve(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := resolve(devs, "I350"); err == nil || !strings.Contains(err.Error(), "ambigua") {
		t.Errorf("ambiguous name must fail: %v", err)
	}
	if guidOf(`\Device\NPF_{4f3a}`) != "{4F3A}" {
		t.Error("guidOf")
	}
}
