package identity

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// MaxHostname is Linux HOST_NAME_MAX.
const MaxHostname = 64

// ValidHostname enforces RFC 1123: dot-separated labels of [A-Za-z0-9-],
// 1-63 chars each, no leading/trailing hyphen, at most 64 chars total.
func ValidHostname(name string) bool {
	if name == "" || len(name) > MaxHostname {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Hosts generates the jail's hosts file without inheriting host mappings.
func Hosts(name string) string {
	hosts := "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"
	if name != "" {
		hosts += fmt.Sprintf("127.0.1.1\t%s\n", name)
	}
	return hosts
}

// ScrubText replaces complete hostname words without modifying longer names.
// Path components stay as they are, because a changed path no longer resolves:
// with hostname "alice", /home/alice is kept but ipp://alice/printers is not.
func ScrubText(text string, names []string, replacement string) string {
	word := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
	}
	var out strings.Builder
	for off := 0; off < len(text); {
		matched := 0
		inPath := off > 0 && text[off-1] == '/' && (off == 1 || text[off-2] != '/')
		if off == 0 || !word(text[off-1]) && !inPath {
			for _, name := range names {
				name = strings.TrimSpace(name)
				end := off + len(name)
				if name != "" && end <= len(text) && strings.EqualFold(text[off:end], name) && (end == len(text) || !word(text[end])) && len(name) > matched {
					matched = len(name)
				}
			}
		}
		if matched > 0 {
			out.WriteString(replacement)
			off += matched
		} else {
			out.WriteByte(text[off])
			off++
		}
	}
	return out.String()
}

// ClockConfig rewrites distribution timezone keys while preserving other lines.
func ClockConfig(text, zone string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		p := strings.TrimLeft(line, " \t")
		for _, key := range []string{"ZONE=", "TIMEZONE="} {
			if strings.HasPrefix(p, key) {
				lines[i] = key + fmt.Sprintf("%q", zone)
				break
			}
		}
	}
	return strings.Join(lines, "\n")
}

// NsswitchFilesFirst moves "files" to the front of the hosts: line. Modules
// such as "resolve" (systemd-resolved) answer from outside the namespace
// and would otherwise return the real host's data before /etc/hosts is read.
func NsswitchFilesFirst(orig string) string {
	lines := strings.Split(orig, "\n")
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		if !strings.HasPrefix(trimmed, "hosts:") {
			continue
		}
		out := []string{"hosts:", "files"}
		skipAction := false
		for _, tok := range strings.Fields(strings.TrimPrefix(trimmed, "hosts:")) {
			if tok == "files" {
				skipAction = true
				continue
			}
			if skipAction && strings.HasPrefix(tok, "[") {
				continue // action bound to the old "files" entry
			}
			skipAction = false
			out = append(out, tok)
		}
		lines[i] = strings.Join(out, " ")
	}
	return strings.Join(lines, "\n")
}

// IsolatedNsswitch limits host lookups to modules that answer from inside the
// network namespace. Others ("resolve", "mdns*", "mymachines", "wins", ...) ask
// host daemons over Unix sockets, so their lookups would bypass the proxy.
func IsolatedNsswitch(orig string) string {
	lines := strings.Split(strings.TrimRight(orig, "\n"), "\n")
	found := false
	for i, line := range lines {
		modules, ok := strings.CutPrefix(strings.TrimLeft(line, " \t"), "hosts:")
		if !ok {
			continue
		}
		found = true
		modules, _, _ = strings.Cut(modules, "#")
		lines[i] = "hosts: files dns"
		if slices.Contains(strings.Fields(modules), "myhostname") { // answers in-process
			lines[i] = "hosts: files myhostname dns"
		}
	}
	if !found {
		lines = append(lines, "hosts: files dns")
	}
	return strings.Join(lines, "\n") + "\n"
}

// RandomMachineID returns a systemd-style machine-id (32 lowercase hex).
func RandomMachineID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// Mark as RFC 4122 v4 like systemd-machine-id-setup does.
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return hex.EncodeToString(b), nil
}

// ValidMachineID reports whether id is 32 lowercase hex characters.
func ValidMachineID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}
