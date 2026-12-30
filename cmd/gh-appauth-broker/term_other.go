//go:build !linux

package main

import (
	"os"
	"os/exec"
)

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func disableEcho(f *os.File) (func(), error) {
	run := func(arg string) error {
		cmd := exec.Command("stty", arg)
		cmd.Stdin = f
		return cmd.Run()
	}
	if err := run("-echo"); err != nil {
		return nil, err
	}
	return func() { _ = run("echo") }, nil
}
