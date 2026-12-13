// Package preload embeds the libc compatibility hooks in the Go executable.
package preload

import (
	_ "embed"
	"os"
	"path/filepath"
)

//go:generate cc -Wall -Wextra -O2 -D_GNU_SOURCE -fstack-protector-strong -fPIC -shared source/hooks.c -o libtzspoof.so -ldl

//go:embed libtzspoof.so
var library []byte

// Extract writes the embedded library in a caller-owned directory (0700).
// The session parent removes this directory only after the command exits.
func Extract() (string, func(), error) {
	dir, err := os.MkdirTemp("", "ghostjail-preload-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	path := filepath.Join(dir, "libtzspoof.so")
	if err := os.WriteFile(path, library, 0o500); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}
