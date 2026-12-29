// Command ghostjail runs a command in a rootless jail with a spoofed
// identity (timezone, hostname, machine-id) and optional network
// isolation that routes all traffic through a proxy with a built-in
// kill switch.
package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/sabz/ghostjail/internal/config"
	"github.com/sabz/ghostjail/internal/identity"
	"github.com/sabz/ghostjail/internal/network"
	"github.com/sabz/ghostjail/internal/sandbox"
)

const version = "0.2.0"

const usage = `ghostjail %s - rootless identity spoofing and network jail

USAGE:
  ghostjail [run] [OPTIONS] [--] [COMMAND [ARGS...]]   (default: $SHELL)
  ghostjail zones [FILTER]                             list timezones
  ghostjail doctor [OPTIONS]                           start a session with OPTIONS and check it
  ghostjail status                                     show the current session
  ghostjail version
  ghostjail tzspoof [OPTIONS] ZONE [OPTIONS] [--] [COMMAND [ARGS...]]

PROFILES:
  -p, --profile NAME      read options from ~/.config/ghostjail/NAME.conf, one per line; options on
                          the command line win, and repeatable ones add up

IDENTITY:
  -t, --tz ZONE           timezone: alias (tokyo, ny), name (Europe/London) or search term
  -H, --hostname NAME     hostname (UTS namespace, /etc/hostname, /etc/hosts)
      --machine-id ID     replace /etc/machine-id: "random" or 32 lowercase hex characters

NETWORK:
  -n, --net MODE          host | none | proxy  (default: proxy if --proxy is set, else host)
  -x, --proxy URL         upstream for --net proxy: socks5://H:P, http://H:P, ss://..., direct://, reject://
                          (default socks5://127.0.0.1:2080). The jail has no other route: kill switch.
                          With none and proxy, host processes and Unix sockets (session bus, Docker,
                          X11/Wayland, tmux, agents) are out of reach too
      --allow NAME        expose a host service again: ssh-agent, gpg-agent, wayland, x11, audio,
                          session-bus; repeatable or comma-separated. --rw SOCKET does it for others
      --direct CIDR       dial CIDR directly from the host network (VPN/intranet); repeatable.
                          "private" = 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
      --dns URL           DNS endpoint: https://IP/dns-query or udp://IP:53; repeatable
                          (default https://1.1.1.1/dns-query, https://8.8.8.8/dns-query); "off" disables
                          UDP needs proxy UDP support or an explicit --direct route; reply timeout 2s
                          Failover on timeout/server failure; last successful server is preferred
  -l, --log FILE          log every connection and DNS query (JSON lines)

FILESYSTEM:
      --private-tmp       empty /tmp, /var/tmp and /dev/shm
      --private-run       empty /run: hides host sockets (docker.sock, D-Bus, ssh/gpg agents)
      --tmp-home          empty $HOME (hides ~/.ssh, ~/.kube, browser profiles, ...)
      --hide PATH         mask a file or directory; repeatable
      --ro PATH           expose PATH read-only (even under a hidden $HOME/tmp); repeatable
      --rw PATH           expose PATH read-write; repeatable
      --clean-env         start with a minimal environment (PATH, HOME, USER, SHELL, TERM, LANG, LC_*)
      --allow-mounts      with --net none/proxy: let programs mount filesystems (bwrap, Flatpak, a
                          nested ghostjail); sockets the host creates later are then reachable
      --host-pid          keep the host's process list with --net none/proxy; background processes
                          then outlive the session
      --no-preload        disable the embedded libc compatibility hooks
      --no-bus            disable system D-Bus timezone/hostname filtering
      --hide-logs         mask /var/log and /run/log
      --env-only          timezone environment/preload only; no namespaces

PRESETS:
      --analysis          for unknown software: --net none (unless --proxy/--net given),
                          private process list, --private-tmp, --private-run, --tmp-home, random --machine-id,
                          --clean-env, --no-preload

OTHER:
  -q, --quiet             no banner or warnings
  -h, --help              this help
`

func main() {
	if len(os.Args) > 1 && os.Args[1] == sandbox.InitArg {
		sandbox.Init() // never returns
	}
	if len(os.Args) > 2 && os.Args[1] == probeArg {
		os.Exit(probe(os.Args[2], os.Args[3:]))
	}
	if filepath.Base(os.Args[0]) == "tzspoof" {
		os.Exit(tzCLI(os.Args[1:]))
	}
	os.Exit(cli(os.Args[1:]))
}

func cli(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "tzspoof":
			return tzCLI(args[1:])
		case "zones":
			filter := ""
			if len(args) > 1 {
				filter = args[1]
			}
			for _, z := range identity.ListZones(filter) {
				fmt.Println(z)
			}
			return 0
		case "doctor":
			return doctor(args[1:])
		case "status":
			return status()
		case "version", "--version", "-v":
			fmt.Println("ghostjail", version)
			return 0
		case "run":
			args = args[1:]
		}
	}

	return runCLI(args, 2)
}

// Only argument errors use the caller's usage code. A command may exit with any code.
func runCLI(args []string, usageErrorCode int) int {
	s, netOpts, err := parseRun(args)
	if err == pflag.ErrHelp {
		fmt.Printf(usage, version)
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghostjail: %v\n", err)
		return usageErrorCode
	}
	if len(s.Command) == 0 {
		shell := os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/sh"
		}
		s.Command = []string{shell}
	}
	if !s.Quiet {
		fmt.Fprintln(os.Stderr, banner(s, netOpts))
		// A slow answer says nothing, so do not wait long for one.
		if err := network.CheckProxy(netOpts.Proxy, 300*time.Millisecond); err != nil && !os.IsTimeout(err) {
			fmt.Fprintf(os.Stderr, "ghostjail: warning: the proxy is not reachable, so connections will fail: %v\n", err)
		}
	}
	if s.Net == config.NetProxy {
		if err := network.SetupLogging(netOpts.LogFile); err != nil {
			fmt.Fprintf(os.Stderr, "ghostjail: %v\n", err)
			return 1
		}
	}
	code, err := runSession(s, netOpts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghostjail: %v\n", err)
	}
	return code
}

var privateNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}

func parseRun(args []string) (*config.Session, network.Options, error) {
	var (
		tz, hostname, machineID, netMode, proxyURL, logFile, profile          string
		direct, hide, roBinds, rwBinds, dns, allow                            []string
		privateTmp, privateRun, tmpHome, analysis, quiet, cleanEnv, noPreload bool
		noBus, hideLogs, envOnly, hostPID, allowMounts                        bool
	)
	// Defining the flags also resets their variables.
	define := func() *pflag.FlagSet {
		fs := pflag.NewFlagSet("ghostjail", pflag.ContinueOnError)
		fs.SetInterspersed(false) // everything after the command belongs to it
		fs.Usage = func() {}
		fs.StringVarP(&profile, "profile", "p", "", "")
		fs.StringVarP(&tz, "tz", "t", "", "")
		fs.StringVarP(&hostname, "hostname", "H", "", "")
		fs.StringVar(&machineID, "machine-id", "", "")
		fs.StringVarP(&netMode, "net", "n", "", "")
		fs.StringVarP(&proxyURL, "proxy", "x", "", "")
		fs.StringArrayVar(&direct, "direct", nil, "")
		fs.StringArrayVar(&dns, "dns", nil, "")
		fs.StringVarP(&logFile, "log", "l", "", "")
		fs.BoolVar(&privateTmp, "private-tmp", false, "")
		fs.BoolVar(&privateRun, "private-run", false, "")
		fs.BoolVar(&tmpHome, "tmp-home", false, "")
		fs.StringArrayVar(&hide, "hide", nil, "")
		fs.StringArrayVar(&roBinds, "ro", nil, "")
		fs.StringArrayVar(&rwBinds, "rw", nil, "")
		fs.StringSliceVar(&allow, "allow", nil, "")
		fs.BoolVar(&cleanEnv, "clean-env", false, "")
		fs.BoolVar(&noPreload, "no-preload", false, "")
		fs.BoolVar(&noBus, "no-bus", false, "")
		fs.BoolVar(&hideLogs, "hide-logs", false, "")
		fs.BoolVar(&envOnly, "env-only", false, "")
		fs.BoolVar(&hostPID, "host-pid", false, "")
		fs.BoolVar(&allowMounts, "allow-mounts", false, "")
		fs.BoolVar(&analysis, "analysis", false, "")
		fs.BoolVarP(&quiet, "quiet", "q", false, "")
		return fs
	}
	fs := define()
	if err := fs.Parse(args); err != nil {
		return nil, network.Options{}, err
	}
	if profile != "" {
		name := profile
		profileArgs, err := loadProfile(name)
		if err != nil {
			return nil, network.Options{}, err
		}
		// Parse the profile first, so that the command line wins.
		fs = define()
		if err := fs.Parse(profileArgs); err != nil {
			return nil, network.Options{}, fmt.Errorf("profile %s: %w", name, err)
		}
		if profile != "" || fs.NArg() > 0 {
			return nil, network.Options{}, fmt.Errorf("profile %s: may contain only options, no commands and no --profile", name)
		}
		if err := fs.Parse(args); err != nil {
			return nil, network.Options{}, err
		}
	}

	s := &config.Session{Command: fs.Args(), Quiet: quiet, PrivateTmp: privateTmp, PrivateRun: privateRun, TmpHome: tmpHome}
	var o network.Options

	if analysis {
		s.PrivateTmp, s.PrivateRun, s.TmpHome = true, true, true
		cleanEnv, noPreload = true, true
		if machineID == "" {
			machineID = "random"
		}
		if netMode == "" && proxyURL == "" {
			netMode = config.NetNone
		}
	}

	if tz != "" {
		z, err := identity.ResolveZone(tz)
		if err != nil {
			return nil, o, err
		}
		s.TZName, s.TZPath = z.Name, z.Path
	}
	if hostname != "" {
		if !identity.ValidHostname(hostname) {
			return nil, o, fmt.Errorf("invalid hostname %q (letters, digits, '-' and '.'; max 64 chars, 63 per label)", hostname)
		}
		s.Hostname = hostname
	}
	switch machineID {
	case "":
	case "random":
		id, err := identity.RandomMachineID()
		if err != nil {
			return nil, o, err
		}
		s.MachineID = id
	default:
		if !identity.ValidMachineID(machineID) {
			return nil, o, fmt.Errorf("invalid --machine-id (want 32 lowercase hex characters)")
		}
		s.MachineID = machineID
	}

	switch {
	case netMode == "" && proxyURL != "":
		netMode = config.NetProxy
	case netMode == "":
		netMode = config.NetHost
	}
	switch netMode {
	case config.NetHost, config.NetNone:
		if proxyURL != "" || len(direct) > 0 || logFile != "" || len(dns) > 0 {
			return nil, o, fmt.Errorf("--proxy, --direct, --dns and --log need --net proxy")
		}
	case config.NetProxy:
		if proxyURL == "" {
			proxyURL = "socks5://127.0.0.1:2080"
		}
		if _, err := network.ParseProxy(proxyURL); err != nil {
			return nil, o, err
		}
		o.Proxy = proxyURL
		for _, d := range direct {
			cidrs := []string{d}
			if d == "private" {
				cidrs = privateNets
			}
			for _, c := range cidrs {
				p, err := netip.ParsePrefix(c)
				if err != nil {
					return nil, o, fmt.Errorf("--direct %q: %w", c, err)
				}
				o.Bypass = append(o.Bypass, p.Masked())
			}
		}
		switch {
		case len(dns) == 0:
			o.DNS = network.DefaultDoH
		case len(dns) == 1 && dns[0] == "off":
		default:
			for _, u := range dns {
				if err := network.ValidateDNS(u); err != nil {
					return nil, o, fmt.Errorf("--dns: %w", err)
				}
			}
			o.DNS = dns
		}
		if logFile != "" {
			abs, err := filepath.Abs(logFile)
			if err != nil {
				return nil, o, err
			}
			o.LogFile = abs
		}
	default:
		return nil, o, fmt.Errorf("--net must be host, none or proxy")
	}
	s.Net = netMode
	if envOnly && (s.Net != config.NetHost || s.Hostname != "" || s.MachineID != "" || s.PrivateTmp || s.PrivateRun || s.TmpHome || hideLogs || len(hide)+len(roBinds)+len(rwBinds) > 0) {
		return nil, o, fmt.Errorf("--env-only cannot be combined with namespace or filesystem isolation options")
	}
	// Sessions that share the host network keep the host's process list, so a
	// program started there may go to the background and outlive the session.
	s.PrivatePID = !hostPID && !envOnly && (analysis || s.Net != config.NetHost)
	s.NoBus, s.HideLogs, s.EnvOnly, s.NoPreload, s.AllowMounts = noBus, hideLogs, envOnly, noPreload, allowMounts

	home := os.Getenv("HOME")
	for _, h := range hide {
		if strings.HasPrefix(h, "~/") && home != "" {
			h = filepath.Join(home, h[2:])
		}
		if !filepath.IsAbs(h) {
			return nil, o, fmt.Errorf("--hide %q: path must be absolute", h)
		}
		s.Hide = append(s.Hide, filepath.Clean(h))
	}
	for i, list := range [][]string{roBinds, rwBinds} {
		for _, b := range list {
			abs, err := filepath.Abs(b)
			if err != nil {
				return nil, o, err
			}
			if _, err := os.Stat(abs); err != nil {
				return nil, o, fmt.Errorf("bind %s: %w", abs, err)
			}
			s.Binds = append(s.Binds, config.Bind{Path: abs, Writable: i == 1})
		}
	}

	for _, name := range allow {
		service, err := findHostService(name)
		if err != nil {
			return nil, o, err
		}
		binds, err := service.find()
		if err != nil {
			// Not fatal, so that a profile also works without a desktop session.
			if !quiet {
				fmt.Fprintf(os.Stderr, "ghostjail: warning: --allow %s: %v\n", name, err)
			}
			continue
		}
		s.Binds = append(s.Binds, binds...)
		s.KeepEnv = append(s.KeepEnv, service.env...)
	}

	s.CleanEnv = cleanEnv
	return s, o, nil
}

func banner(s *config.Session, o network.Options) string {
	parts := []string{"ghostjail:"}
	if s.TZName != "" {
		parts = append(parts, "tz="+s.TZName)
	}
	if s.Hostname != "" {
		parts = append(parts, "hostname="+s.Hostname)
	}
	if s.MachineID != "" {
		parts = append(parts, "machine-id="+s.MachineID[:8]+"...")
	}
	netDesc := "net=" + s.Net
	if s.Net == config.NetProxy {
		netDesc += " via " + network.RedactProxy(o.Proxy)
		if len(o.Bypass) > 0 {
			netDesc += fmt.Sprintf(" (direct: %d ranges)", len(o.Bypass))
		}
		if len(o.DNS) > 0 {
			netDesc += " dns=" + o.DNS[0]
		}
	}
	parts = append(parts, netDesc)
	if s.PrivateTmp {
		parts = append(parts, "private-tmp")
	}
	if s.PrivateRun {
		parts = append(parts, "private-run")
	}
	if s.TmpHome {
		parts = append(parts, "tmp-home")
	}
	if len(s.Hide) > 0 {
		parts = append(parts, fmt.Sprintf("hidden=%d", len(s.Hide)))
	}
	return strings.Join(parts, " ")
}

func status() int {
	if os.Getenv("GHOSTJAIL") != "1" {
		fmt.Println("not inside a ghostjail session")
		return 1
	}
	host, _ := os.Hostname()
	fmt.Printf("ghostjail session\n  timezone : %s\n  hostname : %s\n  network  : %s\n",
		orDash(os.Getenv("GHOSTJAIL_TZ")), host, os.Getenv("GHOSTJAIL_NET"))
	return 0
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
