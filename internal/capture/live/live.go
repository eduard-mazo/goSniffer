// Package live abre capturas en vivo con libpcap/Npcap. Está separado del
// paquete capture para que el resto del código (y sus pruebas) no dependa de cgo.
package live

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"iec104sniffer/internal/capture"
)

// Source es una captura en vivo.
type Source struct {
	h *pcap.Handle
}

// Options configura la captura en vivo.
type Options struct {
	Device  string
	Snaplen int
	// Filters son filtros BPF candidatos; se usa el primero que compile
	// (p.ej. con soporte VLAN y, si el enlace no lo admite, sin él).
	Filters []string
}

// Open abre el dispositivo y aplica el filtro BPF. Devuelve el filtro aplicado.
func Open(o Options) (*Source, string, error) {
	if o.Snaplen <= 0 {
		o.Snaplen = 65535
	}
	ih, err := pcap.NewInactiveHandle(o.Device)
	if err != nil {
		return nil, "", err
	}
	defer ih.CleanUp()
	if err := ih.SetSnapLen(o.Snaplen); err != nil {
		return nil, "", err
	}
	if err := ih.SetPromisc(true); err != nil {
		return nil, "", err
	}
	// Timeout corto: permite atender Ctrl+C y temporizadores sin bloquear.
	if err := ih.SetTimeout(250 * time.Millisecond); err != nil {
		return nil, "", err
	}
	// Búfer de kernel amplio para no perder paquetes si la consola es lenta.
	_ = ih.SetBufferSize(16 << 20)
	// Entregar paquetes en cuanto llegan (visualización interactiva).
	_ = ih.SetImmediateMode(true)

	h, err := ih.Activate()
	if err != nil {
		return nil, "", err
	}
	var applied string
	var lastErr error
	for _, f := range o.Filters {
		if f == "" {
			continue
		}
		if err := h.SetBPFFilter(f); err != nil {
			lastErr = err
			continue
		}
		applied = f
		break
	}
	if applied == "" && lastErr != nil {
		h.Close()
		return nil, "", fmt.Errorf("filtro BPF no válido: %w", lastErr)
	}
	return &Source{h: h}, applied, nil
}

// ReadPacketData implementa capture.Source.
func (s *Source) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	data, ci, err := s.h.ReadPacketData()
	if errors.Is(err, pcap.NextErrorTimeoutExpired) {
		return nil, ci, capture.ErrTimeout
	}
	return data, ci, err
}

// LinkType implementa capture.Source.
func (s *Source) LinkType() layers.LinkType { return s.h.LinkType() }

// Close implementa capture.Source.
func (s *Source) Close() error {
	s.h.Close()
	return nil
}

// Stats informa de paquetes recibidos y perdidos por el driver.
func (s *Source) Stats() string {
	st, err := s.h.Stats()
	if err != nil || st == nil {
		return ""
	}
	return fmt.Sprintf("received %d, dropped by kernel %d, dropped by interface %d",
		st.PacketsReceived, st.PacketsDropped, st.PacketsIfDropped)
}

// FindInterfaceByIP devuelve el nombre del dispositivo pcap que tiene la IP dada.
func FindInterfaceByIP(ip netip.Addr) (string, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return "", err
	}
	for _, d := range devices {
		for _, a := range d.Addresses {
			if addr, ok := netip.AddrFromSlice(a.IP); ok && addr.Unmap() == ip.Unmap() {
				return d.Name, nil
			}
		}
	}
	return "", fmt.Errorf("ninguna interfaz tiene la IP %s (use 'list-interfaces')", ip)
}
