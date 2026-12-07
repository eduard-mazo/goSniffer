package live

import (
	"net/netip"
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"iec104sniffer/internal/capture"
)

// Los filtros generados deben compilar con libpcap real (no requiere privilegios).
func TestGeneratedBPFCompiles(t *testing.T) {
	targets := []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("fd00::1")}
	for _, udp := range []bool{false, true} {
		vlan, plain := capture.BuildBPF(udp, []uint16{502, 2404}, targets, "not host 10.9.9.9")
		for _, f := range []string{vlan, plain} {
			if _, err := pcap.CompileBPFFilter(layers.LinkTypeEthernet, 65535, f); err != nil {
				t.Errorf("BPF %q does not compile: %v", f, err)
			}
		}
		if _, err := pcap.CompileBPFFilter(layers.LinkTypeLinuxSLL, 65535, plain); err != nil {
			t.Errorf("plain BPF %q does not compile on SLL: %v", plain, err)
		}
	}
	for _, ports := range [][]uint16{{2404, 502}, nil} {
		vlan, plain := capture.BuildRecordBPF(ports, targets, "")
		for _, f := range []string{vlan, plain} {
			if _, err := pcap.CompileBPFFilter(layers.LinkTypeEthernet, 65535, f); err != nil {
				t.Errorf("record BPF %q does not compile: %v", f, err)
			}
		}
	}
}
