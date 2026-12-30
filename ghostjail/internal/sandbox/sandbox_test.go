package sandbox

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/sabz/ghostjail/internal/config"
)

func TestHostServicePaths(t *testing.T) {
	env := map[string]string{
		"DBUS_SESSION_BUS_ADDRESS": "unix:abstract=/x;unix:path=/tmp/dbus-1,guid=00",
		"DOCKER_HOST":              "unix:///home/u/.docker/run/docker.sock",
	}
	got := hostServicePaths(func(k string) string { return env[k] }, false)
	for _, want := range []string{"/run/systemd/resolve", "/run/docker.sock", "/tmp/dbus-1", "/home/u/.docker/run/docker.sock"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s is not masked: %v", want, got)
		}
	}
	gotHostRun := hostServicePaths(func(k string) string { return env[k] }, true)
	if slices.Contains(gotHostRun, "/tmp/dbus-1") {
		t.Errorf("hostRun should not mask DBUS_SESSION_BUS_ADDRESS: %v", gotHostRun)
	}
	if !slices.Contains(gotHostRun, "/home/u/.docker/run/docker.sock") || !slices.Contains(gotHostRun, "/run/docker.sock") {
		t.Errorf("hostRun must keep Docker sockets masked: %v", gotHostRun)
	}
	for _, p := range hostServicePaths(func(string) string { return "tcp://127.0.0.1:2375" }, false) {
		if p[:5] != "/run/" {
			t.Errorf("unexpected path %q", p)
		}
	}
}

func TestBoundSockets(t *testing.T) {
	got := parseBoundSockets("Num       RefCount Protocol Flags    Type St Inode Path\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 12345 /tmp/tmux-1000/default\n" +
		"0000000000000000: 00000003 00000000 00000000 0001 03   999 /tmp/tmux-1000/default\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 12346 @/tmp/.X11-unix/X0\n" +
		"0000000000000000: 00000003 00000000 00000000 0001 03 12347\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 12348 /home/u/with space\n")
	if want := []string{"/tmp/tmux-1000/default", "/home/u/with space"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}

	path := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if got, err := BoundSockets(); err != nil || !slices.Contains(got, path) {
		t.Fatalf("own socket not found: %v", err)
	}
}

func TestAllowedSockets(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := &config.Session{Binds: []config.Bind{{Path: "/srv/rw", Writable: true}, {Path: "/srv/ro"}, {Path: sock}}}
	allowed := allowedSockets(s)
	for path, want := range map[string]bool{
		"/srv/rw/deep/s": true, "/srv/rw": true, "/srv/rw2/s": false, "/srv/ro/s": false, sock: true,
		systemBus: true, "/run/systemd/userdb/io.systemd.Multiplexer": true, "/run/docker.sock": false,
	} {
		if within(path, allowed) != want {
			t.Errorf("within(%q) = %v", path, !want)
		}
	}
	if !within("/any/s", []string{"/"}) {
		t.Error("--rw / does not cover everything")
	}
	rt := userRuntimeDir()
	hostRunAllowed := allowedSockets(&config.Session{HostRun: true})
	if !within(filepath.Join(rt, "wayland-1"), hostRunAllowed) || within("/run/docker.sock", hostRunAllowed) {
		t.Errorf("hostRun allowedSockets unexpected: %v", hostRunAllowed)
	}
}

func TestFindSockets(t *testing.T) {
	dir := t.TempDir()
	deep := filepath.Join(dir, "a", "b")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(deep, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := slices.DeleteFunc(findSockets(dir), func(p string) bool { return !within(p, []string{dir}) })
	if !slices.Equal(got, []string{sock}) {
		t.Fatalf("got %q, want only %q", got, sock)
	}
	findSockets(filepath.Join(dir, "missing")) // must not fail
}
