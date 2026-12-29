package main

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sabz/ghostjail/internal/config"
	"github.com/sabz/ghostjail/internal/network"
)

func TestNamespaceOptionsRejectEnvOnly(t *testing.T) {
	for _, args := range [][]string{
		{"--env-only", "-H", "box"}, {"--env-only", "-n", "none"},
		{"--env-only", "--private-tmp"}, {"--env-only", "--hide-logs"},
		{"--env-only", "--machine-id", "random"}, {"--env-only", "--analysis"},
	} {
		if _, _, err := parseRun(args); err == nil {
			t.Errorf("accepted conflicting options: %v", args)
		}
	}
	s, _, err := parseRun([]string{"--env-only", "-t", "tokyo", "--", "date", "-u"})
	if err != nil || !s.EnvOnly || s.TZName != "Asia/Tokyo" || len(s.Command) != 2 || s.Command[1] != "-u" {
		t.Fatalf("env-only parse: %+v, %v", s, err)
	}
}

func TestUDPDNSOptions(t *testing.T) {
	_, o, err := parseRun([]string{"-n", "proxy", "--dns", "udp://1.1.1.1:53", "--dns", "https://8.8.8.8/dns-query"})
	if err != nil || len(o.DNS) != 2 || o.DNS[0] != "udp://1.1.1.1:53" {
		t.Fatalf("DNS options: %+v, %v", o, err)
	}
	if _, _, err := parseRun([]string{"--dns", "udp://1.1.1.1:53"}); err == nil {
		t.Fatal("DNS options silently ignored outside proxy mode")
	}
}

func writeProfile(t *testing.T, name, text string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if err := os.MkdirAll(filepath.Join(dir, "ghostjail"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ghostjail", name+".conf"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestParseProfile(t *testing.T) {
	got, err := parseProfile("# comment\n\n  -x socks5://u:p%23w@h:1  # office\n--direct=private\n--private-tmp # why\n"+
		"--hide ~/a b\n--ro \"~/x #1\"\n--rw\t/srv\t# tab", "/home/u")
	want := []string{"-x", "socks5://u:p%23w@h:1", "--direct=private", "--private-tmp", "--hide", "/home/u/a b",
		"--ro", "/home/u/x #1", "--rw", "/srv"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %q, %v\nwant %q", got, err, want)
	}
	for _, bad := range []string{"\nproxy x", "--\n", "firefox"} {
		if _, err := parseProfile(bad, ""); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestProfileOptions(t *testing.T) {
	writeProfile(t, "work", "-x socks5://127.0.0.1:1\n--direct 10.0.0.0/8\n-H office\n--private-tmp\n")
	s, o, err := parseRun([]string{"-p", "work", "-H", "box", "--direct", "192.168.0.0/16", "--private-tmp=false", "--", "ls", "-p", "x"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Proxy != "socks5://127.0.0.1:1" || s.Hostname != "box" || s.PrivateTmp || len(o.Bypass) != 2 || !slices.Equal(s.Command, []string{"ls", "-p", "x"}) {
		t.Fatalf("session %+v, network %+v", s, o)
	}
	if _, _, err := parseRun([]string{"-p", "missing"}); err == nil || !strings.Contains(err.Error(), "available: work") {
		t.Fatalf("missing profile: %v", err)
	}
	for _, name := range []string{"../work", ".work", "a/b"} {
		if _, _, err := parseRun([]string{"-p", name}); err == nil {
			t.Errorf("accepted profile name %q", name)
		}
	}
	for _, text := range []string{"--no-such-option", "-p work", "--private-tmp true"} {
		writeProfile(t, "bad", text)
		if _, _, err := parseRun([]string{"-p", "bad"}); err == nil || !strings.Contains(err.Error(), "bad") {
			t.Errorf("profile %q: %v", text, err)
		}
	}
}

func TestAllow(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"agent", "wayland-9"} {
		l, err := net.Listen("unix", filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
	}
	t.Setenv("XDG_RUNTIME_DIR", dir)
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(dir, "agent"))
	t.Setenv("WAYLAND_DISPLAY", "wayland-9")
	t.Setenv("DISPLAY", "remote:10.0")
	s, _, err := parseRun([]string{"-q", "-n", "none", "--allow", "ssh-agent,wayland", "--allow", "x11"})
	if err != nil {
		t.Fatal(err)
	}
	want := []config.Bind{{Path: filepath.Join(dir, "agent"), Writable: true}, {Path: filepath.Join(dir, "wayland-9"), Writable: true}}
	if !slices.Equal(s.Binds, want) || !slices.Contains(s.KeepEnv, "WAYLAND_DISPLAY") || slices.Contains(s.KeepEnv, "DISPLAY") {
		t.Fatalf("binds %+v, env %v", s.Binds, s.KeepEnv)
	}
	if _, _, err := parseRun([]string{"--allow", "docker"}); err == nil || !strings.Contains(err.Error(), "ssh-agent") {
		t.Fatalf("unknown name: %v", err)
	}
}

func TestCheckProxy(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	path := filepath.Join(t.TempDir(), "s")
	unix, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close()
	for url, ok := range map[string]bool{
		"": true, "direct://": true, "reject://": true, "ss://YTpiQGg6MQ==": true,
		tcp.Addr().String(): true, "http://u:pw-secret@" + tcp.Addr().String(): true, "socks5://" + path: true,
		"127.0.0.1:1": false, "socks5://u:pw-secret@127.0.0.1:1": false, "socks5://" + path + "x": false,
	} {
		err := network.CheckProxy(url, time.Second)
		if (err == nil) != ok || err != nil && strings.Contains(err.Error(), "pw-secret") {
			t.Errorf("CheckProxy(%q) = %v", url, err)
		}
	}
}

func TestParseTrace(t *testing.T) {
	address, country, err := parseTrace("fl=1\nip=2001:db8::1\nts=1\nloc=DE\n")
	if err != nil || address != "2001:db8::1" || country != "DE" {
		t.Fatalf("%q %q %v", address, country, err)
	}
	if _, _, err := parseTrace("<html>login</html>"); err == nil {
		t.Fatal("accepted a page that is not a trace")
	}
}
