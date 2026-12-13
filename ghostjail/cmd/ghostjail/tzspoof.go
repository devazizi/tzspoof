package main

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/pflag"

	"github.com/sabz/ghostjail/internal/identity"
)

// tzCLI preserves the original two-pass parser: options may surround ZONE,
// and parsing stops at COMMAND so that its own options remain untouched.
func tzCLI(args []string) int {
	var quiet, shell, envOnly, preload, noBus, hideLogs, current, versionFlag bool
	var hostname, list string
	fs := pflag.NewFlagSet("tzspoof", pflag.ContinueOnError)
	fs.SetInterspersed(false)
	fs.Usage = func() {}
	fs.BoolVarP(&quiet, "quiet", "q", false, "")
	fs.BoolVarP(&shell, "shell", "s", false, "")
	fs.BoolVarP(&envOnly, "env-only", "e", false, "")
	fs.BoolVarP(&preload, "preload", "p", false, "")
	fs.BoolVar(&noBus, "no-bus", false, "")
	fs.BoolVar(&hideLogs, "hide-logs", false, "")
	fs.StringVarP(&hostname, "hostname", "H", "", "")
	fs.BoolVarP(&current, "current", "c", false, "")
	fs.BoolVarP(&versionFlag, "version", "v", false, "")
	fs.StringVarP(&list, "list", "l", "", "")
	fs.Lookup("list").NoOptDefVal = ""
	action := func(err error) (int, bool) {
		if err == pflag.ErrHelp {
			fmt.Println("Usage: ghostjail tzspoof [OPTIONS] ZONE [OPTIONS] [--] [COMMAND [ARGS...]]\n  -s --shell   -e --env-only   -q --quiet   -p --preload\n  -H --hostname NAME   --no-bus   --hide-logs\n  -l --list [FILTER]   -c --current   -v --version\n\nFull network and filesystem options: ghostjail --help")
			return 0, true
		}
		if err != nil {
			return 1, true
		}
		if versionFlag {
			fmt.Println("tzspoof (ghostjail)", version)
			return 0, true
		}
		if current {
			fmt.Printf("Timezone: %s\nLocal time: %s\n", identity.CurrentZone(), time.Now().Format(time.RFC1123Z))
			return 0, true
		}
		if fs.Changed("list") {
			if list == "" && len(fs.Args()) > 0 {
				list = fs.Args()[0]
			}
			for _, z := range identity.ListZones(list) {
				fmt.Println(z)
			}
			return 0, true
		}
		return 0, false
	}
	if code, done := action(fs.Parse(args)); done {
		return code
	}
	if len(fs.Args()) == 0 {
		fmt.Fprintln(os.Stderr, "tzspoof: target timezone required")
		return 1
	}
	zone, rest := fs.Args()[0], fs.Args()[1:]
	if code, done := action(fs.Parse(rest)); done {
		return code
	}
	if shell && len(fs.Args()) > 0 {
		fmt.Fprintln(os.Stderr, "tzspoof: --shell cannot be combined with a command")
		return 1
	}
	if envOnly && hostname != "" {
		fmt.Fprintln(os.Stderr, "tzspoof: Error: --hostname needs namespaces and cannot be used with --env-only")
		return 1
	}
	if hostname != "" && !identity.ValidHostname(hostname) {
		fmt.Fprintln(os.Stderr, "tzspoof: Error: invalid hostname")
		return 1
	}
	forward := []string{"-t", zone}
	if quiet {
		forward = append(forward, "-q")
	}
	if hostname != "" {
		forward = append(forward, "-H", hostname)
	}
	if envOnly {
		forward = append(forward, "--env-only")
	}
	if noBus {
		forward = append(forward, "--no-bus")
	}
	if hideLogs {
		forward = append(forward, "--hide-logs")
	}
	forward = append(forward, "--")
	forward = append(forward, fs.Args()...)
	code := cli(forward)
	if code == 2 {
		return 1
	}
	return code
}
