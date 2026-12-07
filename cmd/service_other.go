//go:build !windows

package cmd

import "errors"

var errNotWindows = errors.New("los servicios de Windows solo están disponibles en Windows; en Linux use las unidades systemd de deploy/")

func runAsServiceIfNeeded() bool            { return false }
func serviceInstall(string, []string) error { return errNotWindows }
func serviceUninstall(string) error         { return errNotWindows }
func serviceStart(string) error             { return errNotWindows }
func serviceStop(string) error              { return errNotWindows }
func serviceStatus(string) error            { return errNotWindows }
func setupConsole() (restore func())        { return func() {} }
