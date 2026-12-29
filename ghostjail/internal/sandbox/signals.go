package sandbox

import (
	"os"
	"os/signal"

	"golang.org/x/sys/unix"
)

// CatchSignals keeps this process running on termination signals, so it can
// serve the command until that exits. Caught signals are reset to default by
// execve, so the command still gets them. Signals the caller ignored (nohup)
// stay ignored here and in the command.
func CatchSignals() chan os.Signal {
	sigs := make(chan os.Signal, 4)
	for _, sig := range []os.Signal{unix.SIGINT, unix.SIGQUIT, unix.SIGTERM, unix.SIGHUP} {
		if !signal.Ignored(sig) {
			signal.Notify(sigs, sig)
		}
	}
	return sigs
}

// RelaySignals passes caught signals on. The terminal already delivers INT and
// QUIT to its whole foreground process group, which includes the command.
func RelaySignals(sigs <-chan os.Signal, relay func(os.Signal) error) {
	for sig := range sigs {
		if (sig == unix.SIGINT || sig == unix.SIGQUIT) && inForeground() {
			continue
		}
		_ = relay(sig) // an error means the command has already exited
	}
}

func openTTY() int {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return -1
	}
	return fd
}

// inForeground reports whether this process group owns the terminal.
func inForeground() bool {
	tty := openTTY()
	if tty < 0 {
		return false
	}
	defer unix.Close(tty)
	pgrp, err := unix.IoctlGetInt(tty, unix.TIOCGPGRP)
	return err == nil && pgrp == unix.Getpgrp()
}

// KeepForeground returns a function that takes the terminal back. A jailed
// shell with job control cannot do that itself when it exits: the original
// process group has no ID inside its PID namespace.
func KeepForeground() func() {
	if !inForeground() {
		return func() {}
	}
	return func() {
		tty := openTTY()
		if tty < 0 {
			return
		}
		defer unix.Close(tty)
		signal.Ignore(unix.SIGTTOU) // sent to background groups that do this
		_ = unix.IoctlSetPointerInt(tty, unix.TIOCSPGRP, unix.Getpgrp())
	}
}
