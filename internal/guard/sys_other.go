//go:build !linux && !windows

package guard

import "errors"

var errUnsupported = errors.New("no disponible en este sistema")

type sysProbe struct{}

func (sysProbe) memory() (uint64, uint64, error)     { return 0, 0, errUnsupported }
func (sysProbe) cpuTimes() (uint64, uint64, error)   { return 0, 0, errUnsupported }
func (sysProbe) disk(string) (uint64, uint64, error) { return 0, 0, errUnsupported }
func (sysProbe) self() uint64                        { return goMemory() }
func lowerPriority() error                           { return nil }
