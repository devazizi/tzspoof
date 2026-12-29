package main

import (
	"embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

//go:embed help/*.txt
var helpFiles embed.FS

// helpTopics are files in help/, in the order in which "help" lists them.
var helpTopics = []struct{ name, summary string }{
	{"examples", "commands for common tasks, to copy and change"},
	{"profiles", "save your options in a file"},
	{"network", "proxy URLs, --direct, the kill switch and the log"},
	{"dns", "choose DNS servers"},
	{"services", "use your desktop, sound, SSH agent or Docker (--allow)"},
	{"files", "hide files, or show only some"},
	{"analysis", "run programs that you do not trust"},
	{"identity", "timezone, hostname and machine-id"},
	{"doctor", "what the checks mean, and what to do about problems"},
	{"errors", "messages, symptoms and exit codes"},
}

// commandTopics lead from "COMMAND --help" and "help COMMAND" to a text.
var commandTopics = map[string]string{
	"run": "overview", "status": "overview", "version": "overview", "help": "overview",
	"zones": "identity", "doctor": "doctor", "tzspoof": "tzspoof",
}

func isHelpFlag(arg string) bool { return arg == "-h" || arg == "--help" }

func help(args []string) int {
	topic := "overview"
	if len(args) > 0 && !isHelpFlag(args[0]) {
		topic = args[0]
	}
	if t, ok := commandTopics[topic]; ok {
		topic = t
	}
	if topic == "all" {
		writeTopic(os.Stdout, "overview")
		for _, t := range helpTopics {
			fmt.Printf("\n%s\n%s\n\n", strings.ToUpper(t.name), strings.Repeat("=", len(t.name)))
			writeTopic(os.Stdout, t.name)
		}
		return 0
	}
	if err := writeTopic(os.Stdout, topic); err != nil {
		fmt.Fprintf(os.Stderr, "ghostjail: no help topic %q (topics: %s, all)\n", topic, strings.Join(topicNames(), ", "))
		return 2
	}
	return 0
}

func topicNames() []string {
	var names []string
	for _, t := range helpTopics {
		names = append(names, t.name)
	}
	return names
}

// writeTopic prints one text with the program name as the user typed it, so
// that the examples can be copied.
func writeTopic(w io.Writer, topic string) error {
	text, err := helpFiles.ReadFile("help/" + topic + ".txt")
	if err != nil {
		return err
	}
	cmd := os.Args[0]
	if topic == "tzspoof" && filepath.Base(cmd) != "tzspoof" {
		cmd += " tzspoof"
	}
	replace := strings.NewReplacer("{cmd}", cmd, "{version}", version)
	if _, err := replace.WriteString(w, string(text)); err != nil {
		return err
	}
	if topic == "overview" {
		fmt.Fprintf(w, "MORE HELP: %s help TOPIC\n", cmd)
		for _, t := range helpTopics {
			fmt.Fprintf(w, "  %-20s  %s\n", t.name, t.summary)
		}
		fmt.Fprintf(w, "  %-20s  %s\n", "all", "everything at once")
	}
	return nil
}
