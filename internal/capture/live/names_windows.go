//go:build windows

package live

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// friendlyNames devuelve GUID del adaptador → nombre de Windows ("Ethernet 2").
func friendlyNames() map[string]string {
	size := uint32(16 << 10)
	for range 3 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_ALL_INTERFACES, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil
		}
		out := map[string]string{}
		for a := first; a != nil; a = a.Next {
			out[strings.ToUpper(windows.BytePtrToString(a.AdapterName))] = windows.UTF16PtrToString(a.FriendlyName)
		}
		return out
	}
	return nil
}
