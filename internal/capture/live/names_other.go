//go:build !windows

package live

// friendlyNames solo tiene sentido en Windows (los nombres NPF llevan GUID).
func friendlyNames() map[string]string { return nil }
