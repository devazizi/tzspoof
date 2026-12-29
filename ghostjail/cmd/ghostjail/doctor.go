package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"
	"golang.org/x/sys/unix"

	"github.com/sabz/ghostjail/internal/config"
	"github.com/sabz/ghostjail/internal/identity"
	"github.com/sabz/ghostjail/internal/network"
	"github.com/sabz/ghostjail/internal/sandbox"
)

// probeArg is argv[1] of the command that doctor runs inside the session.
const probeArg = "__ghostjail_probe"

// traceHost answers with the address that a request came from.
const traceHost = "www.cloudflare.com"

// probeSettings tells the probe what the session promises. The paths of
// forbidden sockets follow as separate arguments.
type probeSettings struct {
	Isolated   bool // no host network
	PrivatePID bool
	Hostname   string
	Zone       string
	MachineID  string
	Internet   bool // DNS and HTTPS should work
	Direct     bool // direct://: working, but without a proxy
}

// slowDNS is above any normal first lookup, including the TLS setup for DoH.
const slowDNS = 2 * time.Second

type report struct{ problems int }

func (r *report) line(level, topic, format string, args ...any) {
	fmt.Printf("%-5s %-11s %s\n", level, topic, fmt.Sprintf(format, args...))
}
func (r *report) ok(topic, format string, args ...any)   { r.line("ok", topic, format, args...) }
func (r *report) warn(topic, format string, args ...any) { r.line("warn", topic, format, args...) }
func (r *report) fail(topic, format string, args ...any) {
	r.problems++
	r.line("FAIL", topic, format, args...)
}

// doctor starts a session with the given options and checks it: from the host
// side what only the host can know, and the rest from inside, as programs see it.
func doctor(args []string) int {
	s, o, err := parseRun(args)
	if err == pflag.ErrHelp {
		return help([]string{"doctor"})
	}
	if err == nil && len(s.Command) > 0 {
		err = errors.New("doctor takes only options, no command")
	}
	if err == nil && s.EnvOnly {
		err = errors.New("doctor cannot check --env-only: there is no session")
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghostjail: %v\n", err)
		return 2
	}
	s.Quiet = true
	if err := network.SetupLogging(o.LogFile); err != nil {
		fmt.Fprintf(os.Stderr, "ghostjail: %v\n", err)
		return 1
	}

	var r report
	settings := probeSettings{Isolated: s.Net != config.NetHost, PrivatePID: s.PrivatePID,
		Hostname: s.Hostname, Zone: s.TZName, MachineID: s.MachineID}
	var forbidden []string
	if !settings.Isolated {
		r.warn("network", "shared with the host: no proxy, no kill switch (use -x, -n none or a profile)")
	} else {
		if forbidden, err = sandbox.ForbiddenSockets(s); err != nil {
			fmt.Fprintf(os.Stderr, "ghostjail: list host sockets: %v\n", err)
			return 1
		}
		checkBarrier(&r, s)
	}
	if s.Net == config.NetProxy {
		settings.Direct = strings.HasPrefix(o.Proxy, "direct:")
		settings.Internet = checkUpstream(&r, o)
	}

	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghostjail: locate own binary: %v\n", err)
		return 1
	}
	data, err := json.Marshal(settings)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghostjail: %v\n", err)
		return 1
	}
	s.Binds = append(s.Binds, config.Bind{Path: self}) // visible even with --tmp-home
	s.Command = append([]string{self, probeArg, string(data)}, forbidden...)
	code, err := runSession(s, o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghostjail: %v\n", err)
	}
	if code > 1 {
		r.fail("session", "could not be started, see the error above (exit code %d)", code)
	}
	if code != 0 || r.problems > 0 {
		fmt.Println("\nResult: problems found, see FAIL above.")
		return 1
	}
	fmt.Println("\nResult: no problems found.")
	return 0
}

func checkBarrier(r *report, s *config.Session) {
	switch {
	case s.AllowMounts:
		r.warn("barrier", "--allow-mounts: sockets that the host creates during the session are reachable")
	case !sandbox.BlocksLaterSockets():
		r.warn("barrier", "old kernel: sockets that the host creates during the session are reachable")
	default:
		r.ok("barrier", "the kernel also blocks sockets created during the session")
	}
	var blocked []string
	for _, h := range hostServices {
		binds, err := h.find()
		if err != nil {
			continue
		}
		if sandbox.Allows(s, binds[0].Path) {
			r.warn("allowed", "%s can be used from the session", h.name)
		} else {
			blocked = append(blocked, h.name)
		}
	}
	if len(blocked) > 0 {
		r.line("info", "blocked", "%s (if a program needs one: --allow NAME)", strings.Join(blocked, ", "))
	}
}

// checkUpstream reports whether the session should have internet access.
func checkUpstream(r *report, o network.Options) bool {
	switch {
	case strings.HasPrefix(o.Proxy, "reject:"):
		r.line("info", "proxy", "reject:// refuses every connection, so DNS and internet are not checked")
		return false
	case strings.HasPrefix(o.Proxy, "direct:"):
		r.warn("proxy", "direct:// uses no proxy: websites see your real address")
		return true
	}
	if err := network.CheckProxy(o.Proxy, 5*time.Second); err != nil {
		r.fail("proxy", "%s is not reachable: %v", network.RedactProxy(o.Proxy), err)
		r.line("info", "internet", "not checked, because it needs the proxy")
		return false
	}
	r.ok("proxy", "%s accepts connections", network.RedactProxy(o.Proxy))
	return true
}

// probe runs inside the session.
func probe(data string, forbidden []string) int {
	var want probeSettings
	if err := json.Unmarshal([]byte(data), &want); err != nil {
		fmt.Fprintf(os.Stderr, "ghostjail: decode probe settings: %v\n", err)
		return 2
	}
	var r report
	probeIdentity(&r, want)
	probePrivileges(&r)
	probeProcesses(&r, want.PrivatePID)
	if want.Isolated {
		probeSockets(&r, forbidden)
		probeCards(&r)
	}
	if want.Internet {
		probeInternet(&r, want.Direct)
	}
	if r.problems > 0 {
		return 1
	}
	return 0
}

func probeIdentity(r *report, want probeSettings) {
	host, _ := os.Hostname()
	id, _ := os.ReadFile("/etc/machine-id")
	for _, c := range []struct{ topic, got, want, option string }{
		{"hostname", host, want.Hostname, "-H"},
		{"timezone", identity.CurrentZone(), want.Zone, "-t"},
		{"machine-id", strings.TrimSpace(string(id)), want.MachineID, "--machine-id random"},
	} {
		switch {
		case c.want == "":
			r.line("info", c.topic, "your real one is visible (%s changes it)", c.option)
		case c.got != c.want:
			r.fail(c.topic, "programs see %q instead of %q", c.got, c.want)
		default:
			r.ok(c.topic, "programs see %s", c.want)
		}
	}
}

func probePrivileges(r *report) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		r.fail("privileges", "%v", err)
		return
	}
	fields := map[string]string{}
	for line := range strings.Lines(string(status)) {
		k, v, _ := strings.Cut(line, ":")
		fields[k] = strings.TrimSpace(v)
	}
	if strings.Trim(fields["CapEff"]+fields["CapPrm"], "0") != "" || fields["NoNewPrivs"] != "1" {
		r.fail("privileges", "capabilities %s, no_new_privs %s", fields["CapEff"], fields["NoNewPrivs"])
		return
	}
	r.ok("privileges", "no capabilities, sudo and setuid programs have no effect")
}

func probeProcesses(r *report, private bool) {
	entries, _ := os.ReadDir("/proc")
	others := 0
	for _, e := range entries {
		// PID 1 is the init process of the session.
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid != 1 && pid != os.Getpid() {
			others++
		}
	}
	switch {
	case !private:
		r.warn("processes", "programs on the host are visible and can be signalled (%d)", others)
	case others > 0:
		r.fail("processes", "%d processes from outside the session are visible", others)
	default:
		r.ok("processes", "programs on the host are hidden")
	}
}

func probeSockets(r *report, forbidden []string) {
	var reached []string
	for _, p := range forbidden {
		for _, kind := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM, unix.SOCK_SEQPACKET} {
			fd, err := unix.Socket(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
			if err != nil {
				r.fail("sockets", "cannot test: %v", err)
				return
			}
			err = unix.Connect(fd, &unix.SockaddrUnix{Name: p})
			unix.Close(fd)
			if err == nil || err == unix.EAGAIN {
				reached = append(reached, p)
				break
			}
		}
	}
	if len(reached) > 0 {
		r.fail("sockets", "%d of %d host sockets are reachable: %s", len(reached), len(forbidden), strings.Join(reached, " "))
		return
	}
	r.ok("sockets", "none of the %d host sockets is reachable", len(forbidden))
}

func probeCards(r *report) {
	var own, listed []string
	cards, err := net.Interfaces()
	if err != nil {
		r.fail("cards", "%v", err)
		return
	}
	for _, c := range cards {
		own = append(own, c.Name)
	}
	paths, _ := filepath.Glob("/sys/class/net/*/address")
	for _, p := range paths {
		listed = append(listed, filepath.Base(filepath.Dir(p)))
	}
	slices.Sort(own)
	if !slices.Equal(own, listed) {
		r.fail("cards", "/sys lists %s, but the session has only %s", strings.Join(listed, " "), strings.Join(own, " "))
		return
	}
	r.ok("cards", "only %s visible, the host's MAC addresses are hidden", strings.Join(own, " and "))
}

func probeInternet(r *report, direct bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := net.DefaultResolver.LookupHost(ctx, traceHost); err != nil {
		r.fail("dns", "%v (try another --dns server)", err)
		return
	}
	if took := time.Since(start); took > slowDNS {
		r.warn("dns", "slow, answered in %.1f s: the first --dns server probably fails, so try another one first", took.Seconds())
	} else {
		r.ok("dns", "answered in %d ms", took.Milliseconds())
	}

	address, country, err := exitAddress(ctx)
	switch {
	case err != nil:
		r.fail("internet", "%v", err)
	case direct:
		r.ok("internet", "works; websites see your real address %s (%s)", address, country)
	default:
		r.ok("internet", "works; websites see %s (%s), which should be your proxy", address, country)
	}
}

func exitAddress(ctx context.Context) (address, country string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+traceHost+"/cdn-cgi/trace", nil)
	if err != nil {
		return "", "", err
	}
	res, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
	if err != nil {
		return "", "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return "", "", err
	}
	return parseTrace(string(body))
}

func parseTrace(body string) (address, country string, err error) {
	for line := range strings.Lines(body) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "ip":
			address = v
		case "loc":
			country = v
		}
	}
	if net.ParseIP(address) == nil {
		return "", "", fmt.Errorf("unexpected answer from %s", traceHost)
	}
	return address, country, nil
}
