package main

import (
	"os"

	sysunix "golang.org/x/sys/unix"
)

func isTerminal(f *os.File) bool {
	_, err := sysunix.IoctlGetTermios(int(f.Fd()), sysunix.TCGETS)
	return err == nil
}

// disableEcho uses termios directly because distroless containers have no stty.
func disableEcho(f *os.File) (func(), error) {
	fd := int(f.Fd())
	t, err := sysunix.IoctlGetTermios(fd, sysunix.TCGETS)
	if err != nil {
		return nil, err
	}
	orig := *t
	t.Lflag &^= sysunix.ECHO
	if err := sysunix.IoctlSetTermios(fd, sysunix.TCSETS, t); err != nil {
		return nil, err
	}
	return func() { _ = sysunix.IoctlSetTermios(fd, sysunix.TCSETS, &orig) }, nil
}
