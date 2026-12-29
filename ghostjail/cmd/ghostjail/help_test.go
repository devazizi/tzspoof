package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func topicText(t *testing.T, topic string) string {
	t.Helper()
	text, err := helpFiles.ReadFile("help/" + topic + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func TestHelpTopics(t *testing.T) {
	want := []string{"overview.txt", "tzspoof.txt"}
	for _, topic := range helpTopics {
		want = append(want, topic.name+".txt")
	}
	slices.Sort(want)
	files, err := helpFiles.ReadDir("help")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, f.Name())
	}
	if !slices.Equal(got, want) {
		t.Fatalf("files %v, topics %v", got, want)
	}
	for _, f := range got {
		topic := strings.TrimSuffix(f, ".txt")
		var out strings.Builder
		if err := writeTopic(&out, topic); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "{cmd}") || strings.Contains(out.String(), "{version}") {
			t.Errorf("%s: placeholder left", topic)
		}
		for i, line := range strings.Split(topicText(t, topic), "\n") {
			// Example commands stay on one line, so that they can be copied.
			example := strings.HasPrefix(line, "  {cmd} ") || strings.HasPrefix(line, "  jq ")
			width := len(strings.NewReplacer("{cmd}", "ghostjail", "{version}", version).Replace(line))
			if width > 80 && !example {
				t.Errorf("%s:%d: %d columns", f, i+1, width)
			}
			if strings.ContainsFunc(line, func(r rune) bool { return r < ' ' || r > '~' }) || strings.TrimRight(line, " ") != line {
				t.Errorf("%s:%d: only printable ASCII without trailing spaces: %q", f, i+1, line)
			}
		}
	}
}

// The help has to name every option of the program, and no others.
func TestHelpMatchesOptions(t *testing.T) {
	option := regexp.MustCompile(`--([a-z][a-z-]*)`)
	for source, topics := range map[string][]string{
		"main.go":    {"overview", "examples", "profiles", "network", "dns", "services", "files", "analysis", "identity", "doctor", "errors"},
		"tzspoof.go": {"tzspoof"},
	} {
		code, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		defined := map[string]bool{"help": true}
		for _, m := range regexp.MustCompile(`fs\.\w+Var\w*\(&\w+, "([a-z-]+)"`).FindAllStringSubmatch(string(code), -1) {
			defined[m[1]] = true
		}
		if len(defined) < 10 {
			t.Fatalf("found only %v in %s", defined, source)
		}
		for name := range defined {
			if !regexp.MustCompile(`(?m)^ .*--` + name + `\b`).MatchString(topicText(t, topics[0])) {
				t.Errorf("--%s is not in %s.txt", name, topics[0])
			}
		}
		for _, topic := range topics {
			for line := range strings.Lines(topicText(t, topic)) {
				line, _, _ = strings.Cut(line, " -- ") // the options of other programs follow
				for _, m := range option.FindAllStringSubmatch(line, -1) {
					if !defined[m[1]] {
						t.Errorf("%s.txt: there is no --%s", topic, m[1])
					}
				}
			}
		}
	}
	for _, s := range hostServices {
		for _, topic := range []string{"overview", "services"} {
			if !strings.Contains(topicText(t, topic), s.name) {
				t.Errorf("%s.txt does not mention --allow %s", topic, s.name)
			}
		}
	}
}

// Every example has to be a valid command line.
func TestHelpExamples(t *testing.T) {
	_, profile, _ := strings.Cut(topicText(t, "profiles"), "Example content:\n\n")
	profile, _, _ = strings.Cut(profile, "\n\n")
	if !strings.Contains(profile, "--proxy") {
		t.Fatalf("example profile: %q", profile)
	}
	writeProfile(t, "work", profile)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(home)
	for _, dir := range []string{".ssh", ".kube", ".local/bin", "sample", "out"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(".gitconfig", nil, 0o600); err != nil {
		t.Fatal(err)
	}

	example := regexp.MustCompile(`(?m)^ +\{cmd\} (.*)$`)
	count := 0
	for _, topic := range append([]string{"overview"}, topicNames()...) {
		text := topicText(t, topic)
		if topic == "overview" {
			_, text, _ = strings.Cut(text, "\nEXAMPLES:\n") // skip the syntax lines
		}
		for _, m := range example.FindAllString(text, -1) {
			// Let the shell split the line: one argument per line, "#" before each command.
			script := `record() { printf '%s\n' '#' "$@"; }; ` + strings.ReplaceAll(m, "{cmd}", "record")
			out, err := exec.Command("sh", "-c", script).Output()
			if err != nil {
				t.Errorf("%s: %s: %v", topic, m, err)
				continue
			}
			for _, command := range strings.Split(string(out), "#\n")[1:] {
				args := strings.Split(strings.TrimSuffix(command, "\n"), "\n")
				switch args[0] {
				case "zones", "status", "help":
					continue
				case "doctor":
					args = args[1:]
				}
				count++
				s, _, err := parseRun(args)
				if err != nil && !strings.HasPrefix(err.Error(), "bind /run/docker.sock") {
					t.Errorf("%s: %s: %v", topic, strings.TrimSpace(m), err)
				} else if err == nil && strings.Contains(m, " -- ") && len(s.Command) == 0 && !strings.Contains(m, "doctor") {
					t.Errorf("%s: %s: the command was lost", topic, m)
				}
			}
		}
	}
	if count < 60 {
		t.Errorf("found only %d examples", count)
	}
}
