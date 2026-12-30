package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/sabz/ghostjail/internal/config"
)

// Unix sockets with filesystem names ignore network namespaces: a tmux server,
// an X server or an ssh ControlMaster would act from the host network on the
// jail's behalf. Sessions without host networking are cut off in two steps.
// hideHostSockets masks what exists at the start, so programs in the jail can
// neither reach nor replace it. restrictSockets then makes the kernel refuse
// all other sockets created outside the session, including later ones.

// landlockSocketABI is the first Landlock version that controls connecting to
// Unix sockets with filesystem names (LANDLOCK_ACCESS_FS_RESOLVE_UNIX).
const landlockSocketABI = 9

// systemBus is either the filtering proxy or, with --no-bus, the real bus.
const systemBus = "/run/dbus/system_bus_socket"

// accountSockets answer user and group lookups. Without them, users that are
// not in /etc/passwd have no name in the jail, and e.g. ssh refuses to start.
var accountSockets = []string{"/run/systemd/userdb", "/run/nslcd", "/var/lib/sss/pipes"}

// BoundSockets lists the Unix sockets with filesystem names that are bound in
// the caller's network namespace.
func BoundSockets() ([]string, error) {
	data, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		return nil, err
	}
	return parseBoundSockets(string(data)), nil
}

func parseBoundSockets(table string) []string {
	var paths []string
	seen := map[string]bool{}
	for line := range strings.Lines(table) {
		// Num RefCount Protocol Flags Type St Inode Path; abstract names start with "@".
		_, path, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " /")
		if ok && !seen[path] {
			seen[path] = true
			paths = append(paths, "/"+path)
		}
	}
	return paths
}

// findSockets lists the sockets below dir and in the X11 and tmux directories.
// BoundSockets misses those of other network namespaces, which in a nested
// session includes all sockets of the host. Other filesystems below dir, such
// as disks in /run/media, are skipped.
func findSockets(dir string) []string {
	paths, _ := filepath.Glob("/tmp/.X11-unix/*")
	tmux, _ := filepath.Glob("/tmp/tmux-*/*")
	paths = append(paths, tmux...)
	var root, st unix.Stat_t
	if unix.Lstat(dir, &root) != nil {
		return paths
	}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		switch {
		case err != nil: // unreadable for the jail as well, or already gone
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
		case d.IsDir():
			if unix.Lstat(p, &st) != nil || st.Dev != root.Dev {
				return filepath.SkipDir
			}
		case d.Type()&os.ModeSocket != 0:
			paths = append(paths, p)
		}
		return nil
	})
	return paths
}

// userRuntimeDir returns the default per-user runtime directory (/run/user/UID).
func userRuntimeDir() string {
	return fmt.Sprintf("/run/user/%d", os.Getuid())
}

// hostServicePaths lists daemons that act from the host network or describe it.
// With hostRun, DBUS_SESSION_BUS_ADDRESS is left visible alongside /run/user/UID.
func hostServicePaths(getenv func(string) string, hostRun bool) []string {
	paths := []string{
		// Resolvers: nss-resolve, nscd and mDNS clients.
		"/run/systemd/resolve", "/run/nscd", "/run/avahi-daemon",
		// Container and VM managers.
		"/run/docker.sock", "/run/containerd", "/run/podman", "/run/crio", "/run/libvirt",
		// Descriptions of the host's network cards, with their MAC addresses.
		"/run/NetworkManager",
	}
	cards, _ := filepath.Glob("/run/udev/data/n[0-9]*")
	paths = append(paths, cards...)
	// Non-default locations, e.g. unix:path=/tmp/dbus-X,guid=... or unix:///path.
	keys := []string{"DOCKER_HOST"}
	if !hostRun {
		keys = append(keys, "DBUS_SESSION_BUS_ADDRESS")
	}
	for _, key := range keys {
		for _, addr := range strings.Split(getenv(key), ";") {
			p, ok := strings.CutPrefix(addr, "unix:")
			if !ok {
				continue
			}
			p, _, _ = strings.Cut(strings.TrimPrefix(p, "path="), ",")
			if filepath.IsAbs(p) {
				paths = append(paths, filepath.Clean(p))
			}
		}
	}
	return paths
}

// allowedSockets lists the sockets, and directories with sockets, that stay
// reachable: --host-run keeps /run/user/UID, --rw exposes everything below its
// path, and --ro only a socket itself.
func allowedSockets(s *config.Session) []string {
	allowed := append([]string{systemBus}, accountSockets...)
	if s.HostRun {
		allowed = append(allowed, userRuntimeDir())
	}
	for _, b := range s.Binds {
		if b.Writable || isSocket(b.Path) {
			allowed = append(allowed, b.Path)
		}
	}
	return allowed
}

func isSocket(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode()&os.ModeSocket != 0
}

func within(path string, dirs []string) bool {
	for _, d := range dirs {
		if path == d || strings.HasPrefix(path, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}

// hideHostServices masks hostServicePaths and, unless --host-run is set, the
// user's runtime directory (session bus, "systemd --user", Wayland, agents).
// It runs before --ro/--rw binds are attached, so those expose single entries again.
func hideHostServices(sc *scratch, s *config.Session) error {
	paths := hostServicePaths(os.Getenv, s.HostRun)
	if dir, err := config.ProfileDir(); err == nil {
		paths = append(paths, dir)
	}
	for _, p := range paths {
		if err := hidePath(sc, p); err != nil && !unreachable(err) {
			return err
		}
	}
	if s.HostRun {
		return nil
	}
	err := mountTmpfs(userRuntimeDir(), "0700")
	if err != nil && !unreachable(err) {
		return err
	}
	return nil
}

// hideHostSockets masks the sockets from BoundSockets and findSockets. It runs
// after all other mounts, so it also covers directories exposed with --ro.
func hideHostSockets(sc *scratch, s *config.Session) error {
	allowed := allowedSockets(s)
	for _, p := range append(findSockets("/run"), s.HostSockets...) {
		p, err := filepath.EvalSymlinks(p) // e.g. /var/run
		if err != nil || !isSocket(p) || within(p, allowed) {
			continue
		}
		if err := hidePath(sc, p); err != nil && !unreachable(err) {
			return err
		}
	}
	return nil
}

// unreachable: a path that is gone, or that this user cannot even stat, is
// out of the jail's reach too.
func unreachable(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission)
}

// restrictSockets makes the kernel refuse connections from this thread, and
// from the command it starts, to Unix sockets created outside the session.
// It needs no_new_privs. Landlock also forbids all mounts, hence AllowMounts.
func restrictSockets(s *config.Session) error {
	if s.AllowMounts {
		return nil
	}
	if !BlocksLaterSockets() {
		warn(s, "this kernel cannot block Unix sockets that the host creates during the session (needs Landlock ABI %d)", landlockSocketABI)
		return nil
	}
	// Landlock denies renames and links between directories unless a rule
	// allows them, so REFER has to be handled and allowed everywhere.
	attr := unix.LandlockRulesetAttr{Handled_access_fs: unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX | unix.LANDLOCK_ACCESS_FS_REFER}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("landlock ruleset: %w", errno)
	}
	defer unix.Close(int(fd))
	if err := landlockAllow(int(fd), "/", unix.LANDLOCK_ACCESS_FS_REFER); err != nil {
		return err
	}
	for _, p := range allowedSockets(s) {
		if err := landlockAllow(int(fd), p, unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX); err != nil && !unreachable(err) {
			return err
		}
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return fmt.Errorf("landlock restrict: %w", errno)
	}
	return nil
}

// BlocksLaterSockets reports whether the kernel can refuse sockets that the
// host creates after the start of a session.
func BlocksLaterSockets() bool {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	return errno == 0 && abi >= landlockSocketABI
}

// ForbiddenSockets lists the host sockets that this user may use, but that a
// session with these settings has to block.
func ForbiddenSockets(s *config.Session) ([]string, error) {
	bound, err := BoundSockets()
	if err != nil {
		return nil, err
	}
	allowed := allowedSockets(s)
	var paths []string
	for _, p := range slices.Concat(bound, findSockets("/run"), findSockets(userRuntimeDir())) {
		p, err := filepath.EvalSymlinks(p)
		if err == nil && isSocket(p) && !within(p, allowed) && unix.Access(p, unix.W_OK) == nil {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths), nil
}

func landlockAllow(ruleset int, path string, access uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("landlock rule %s: %w", path, err)
	}
	defer unix.Close(fd)
	rule := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(fd)}
	if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock rule %s: %w", path, errno)
	}
	return nil
}
