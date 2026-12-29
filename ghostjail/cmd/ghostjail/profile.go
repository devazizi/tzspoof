package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sabz/ghostjail/internal/config"
)

const profileExt = ".conf"

// loadProfile returns the options in ~/.config/ghostjail/NAME.conf.
func loadProfile(name string) ([]string, error) {
	if strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") {
		return nil, fmt.Errorf("invalid profile name %q", name)
	}
	dir, err := config.ProfileDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name+profileExt)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no profile %q: %s does not exist (%s)", name, path, availableProfiles(dir))
	}
	if err != nil {
		return nil, fmt.Errorf("read profile: %w", err)
	}
	args, err := parseProfile(string(data), os.Getenv("HOME"))
	if err != nil {
		return nil, fmt.Errorf("%s:%w", path, err)
	}
	return args, nil
}

func availableProfiles(dir string) string {
	files, _ := filepath.Glob(filepath.Join(dir, "*"+profileExt))
	if len(files) == 0 {
		return "there are no profiles yet"
	}
	for i, f := range files {
		files[i] = strings.TrimSuffix(filepath.Base(f), profileExt)
	}
	return "available: " + strings.Join(files, ", ")
}

// parseProfile reads one command-line option per line: "--option", "--option
// value" or "--option=value". The value is the rest of the line; quotes around
// it are optional and keep " #", which otherwise starts a comment.
func parseProfile(text, home string) ([]string, error) {
	var args []string
	n := 0
	for line := range strings.Lines(text) {
		n++
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] != '-' || strings.Trim(line, "-") == "" {
			return nil, fmt.Errorf("%d: want an option such as \"--direct private\"", n)
		}
		option, value := line, ""
		sep := strings.IndexAny(line, " \t=")
		if sep >= 0 {
			option, value = line[:sep], strings.TrimSpace(line[sep+1:])
		}
		value = profileValue(value)
		if rest, ok := strings.CutPrefix(value, "~/"); ok && home != "" {
			value = filepath.Join(home, rest)
		}
		switch {
		case value == "":
			args = append(args, option)
		case sep >= 0 && line[sep] == '=':
			args = append(args, option+"="+value)
		default:
			args = append(args, option, value)
		}
	}
	return args, nil
}

func profileValue(v string) string {
	if len(v) > 1 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	if i := strings.Index(" "+strings.ReplaceAll(v, "\t", " "), " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}
