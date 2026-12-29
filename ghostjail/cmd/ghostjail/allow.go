package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sabz/ghostjail/internal/config"
)

// hostService is a program outside the session that --allow NAME exposes.
type hostService struct {
	name string
	env  []string // variables that locate it, kept with --clean-env
	find func() ([]config.Bind, error)
}

var hostServices = []hostService{
	{"ssh-agent", []string{"SSH_AUTH_SOCK"}, func() ([]config.Bind, error) {
		return shareAll(os.Getenv("SSH_AUTH_SOCK"))
	}},
	{"gpg-agent", []string{"GNUPGHOME"}, func() ([]config.Bind, error) {
		return shareAll(runtimePath("gnupg"))
	}},
	{"wayland", []string{"WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"}, func() ([]config.Bind, error) {
		display := os.Getenv("WAYLAND_DISPLAY")
		if display == "" {
			return nil, errors.New("$WAYLAND_DISPLAY is not set")
		}
		return shareAll(runtimePath(display))
	}},
	{"x11", []string{"DISPLAY", "XAUTHORITY"}, findX11},
	{"audio", []string{"XDG_RUNTIME_DIR", "PULSE_SERVER", "PIPEWIRE_REMOTE"}, func() ([]config.Bind, error) {
		pipewire, err := shareAll(runtimePath("pipewire-0"))
		pulse, pulseErr := shareAll(runtimePath("pulse"))
		if err != nil && pulseErr != nil {
			return nil, err
		}
		return append(pipewire, pulse...), nil
	}},
	{"session-bus", []string{"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"}, func() ([]config.Bind, error) {
		path := runtimePath("bus")
		if addr, ok := strings.CutPrefix(os.Getenv("DBUS_SESSION_BUS_ADDRESS"), "unix:path="); ok {
			path, _, _ = strings.Cut(addr, ",")
		}
		return shareAll(path)
	}},
}

func findHostService(name string) (hostService, error) {
	var names []string
	for _, s := range hostServices {
		if s.name == name {
			return s, nil
		}
		names = append(names, s.name)
	}
	return hostService{}, fmt.Errorf("--allow %q: unknown name (use %s, or --rw PATH for any other socket)", name, strings.Join(names, ", "))
}

// runtimePath resolves names below $XDG_RUNTIME_DIR; absolute paths stay.
func runtimePath(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	return filepath.Join(dir, name)
}

func shareAll(path string) ([]config.Bind, error) {
	if path == "" {
		return nil, errors.New("not running")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	return []config.Bind{{Path: path, Writable: true}}, nil
}

func findX11() ([]config.Bind, error) {
	host, display, ok := strings.Cut(os.Getenv("DISPLAY"), ":")
	if !ok {
		return nil, errors.New("$DISPLAY is not set")
	}
	if host != "" && host != "unix" {
		return nil, fmt.Errorf("$DISPLAY uses the network (%s), not a local socket", host)
	}
	number, _, _ := strings.Cut(display, ".")
	binds, err := shareAll("/tmp/.X11-unix/X" + number)
	if err != nil {
		return nil, err
	}
	auth := os.Getenv("XAUTHORITY")
	if auth == "" {
		auth = filepath.Join(os.Getenv("HOME"), ".Xauthority")
	}
	if _, err := os.Stat(auth); err == nil && filepath.IsAbs(auth) {
		binds = append(binds, config.Bind{Path: auth})
	}
	return binds, nil
}
