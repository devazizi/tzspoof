// Package preload embeds the libc compatibility hooks in the Go executable.
package preload

import (
	_ "embed"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

//go:generate cc -Wall -Wextra -O2 -D_GNU_SOURCE -fstack-protector-strong -fPIC -shared source/hooks.c -o libtzspoof.so -ldl

//go:embed libtzspoof.so
var library []byte

// ErrNoExecDir means that no candidate directory allows loading a library.
var ErrNoExecDir = errors.New("every writable temporary directory is mounted noexec")

// execDir returns a writable directory whose files may be mapped as code. The
// dynamic loader reports an error in every process for a library under a
// noexec mount, which is a common hardening of /tmp.
func execDir() (string, error) {
	candidates := []string{os.TempDir(), os.Getenv("XDG_RUNTIME_DIR")}
	if cache, err := os.UserCacheDir(); err == nil {
		candidates = append(candidates, cache)
	}
	for _, dir := range candidates {
		var st unix.Statfs_t
		if filepath.IsAbs(dir) && unix.Statfs(dir, &st) == nil && st.Flags&unix.ST_NOEXEC == 0 && unix.Access(dir, unix.W_OK) == nil {
			return dir, nil
		}
	}
	return "", ErrNoExecDir
}

// Extract writes the embedded library in a caller-owned directory (0700).
// The session parent removes this directory only after the command exits.
func Extract() (string, func(), error) {
	base, err := execDir()
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp(base, "ghostjail-preload-")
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
