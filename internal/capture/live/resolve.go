package live

import (
	"fmt"
	"strings"

	"github.com/google/gopacket/pcap"
)

// Device es una interfaz de captura con su nombre "amigable" (en Windows, el
// que muestra el Panel de control, p.ej. "Ethernet 2").
type Device struct {
	pcap.Interface
	Friendly string
}

// Devices lista las interfaces de captura con su nombre amigable.
func Devices() ([]Device, error) {
	ifs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	names := friendlyNames()
	out := make([]Device, len(ifs))
	for i, d := range ifs {
		out[i] = Device{Interface: d, Friendly: names[guidOf(d.Name)]}
	}
	return out, nil
}

// guidOf extrae el GUID de un nombre Npcap ("\Device\NPF_{GUID}" → "{GUID}").
func guidOf(name string) string {
	if i := strings.Index(name, "{"); i >= 0 {
		return strings.ToUpper(name[i:])
	}
	return ""
}

// ResolveDevice traduce lo que escribe el usuario en --iface al nombre que
// necesita libpcap/Npcap. Acepta el nombre exacto, el nombre amigable de
// Windows ("Ethernet 2") o un fragmento único del nombre o la descripción
// ("I350", "{4F3A"). Si nada coincide devuelve el texto tal cual.
func ResolveDevice(name string) (string, error) {
	devs, err := Devices()
	if err != nil {
		return "", err
	}
	return resolve(devs, name)
}

func resolve(devs []Device, name string) (string, error) {
	for _, d := range devs {
		if d.Name == name {
			return d.Name, nil
		}
	}
	for _, d := range devs {
		if d.Friendly != "" && strings.EqualFold(d.Friendly, name) {
			return d.Name, nil
		}
	}
	q := strings.ToLower(name)
	var hits []Device
	for _, d := range devs {
		if strings.Contains(strings.ToLower(d.Name), q) || strings.Contains(strings.ToLower(d.Description), q) ||
			strings.Contains(strings.ToLower(d.Friendly), q) {
			hits = append(hits, d)
		}
	}
	switch len(hits) {
	case 0:
		return name, nil
	case 1:
		return hits[0].Name, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "la interfaz %q es ambigua; coincide con:", name)
	for _, d := range hits {
		fmt.Fprintf(&b, "\n  %s  %s %s", d.Name, d.Friendly, d.Description)
	}
	return "", fmt.Errorf("%s", b.String())
}
