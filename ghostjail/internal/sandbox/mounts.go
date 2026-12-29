package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/sabz/ghostjail/internal/config"
	"github.com/sabz/ghostjail/internal/identity"
)

// scratch is a private tmpfs temporarily attached to a directory so that
// open_tree(OPEN_TREE_CLONE) can clone files from it (Linux rejects
// OPEN_TREE_CLONE on detached fsmounts with EINVAL). Files are never unlinked:
// mounting over an unlinked file fails with ENOENT, which would break nested
// sessions. Close() detaches and removes the temporary mountpoint.
type scratch struct {
	fd       int
	parentFD int
	name     string
}

// maskFile is the empty scratch file that hidePath mounts over files.
const maskFile = "mask"

func newScratch() (*scratch, error) {
	fs, err := unix.Fsopen("tmpfs", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("fsopen tmpfs: %w", err)
	}
	defer unix.Close(fs)
	if err := unix.FsconfigCreate(fs); err != nil {
		return nil, fmt.Errorf("fsconfig create: %w", err)
	}
	mnt, err := unix.Fsmount(fs, unix.FSMOUNT_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("fsmount: %w", err)
	}
	dir, err := os.MkdirTemp("", "ghostjail-*")
	if err != nil {
		unix.Close(mnt)
		return nil, fmt.Errorf("scratch dir: %w", err)
	}
	parentFD, err := unix.Open(filepath.Dir(dir), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		unix.Close(mnt)
		_ = os.Remove(dir)
		return nil, fmt.Errorf("open scratch parent: %w", err)
	}
	if err := unix.MoveMount(mnt, "", unix.AT_FDCWD, dir, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		unix.Close(mnt)
		unix.Close(parentFD)
		_ = os.Remove(dir)
		return nil, fmt.Errorf("attach scratch: %w", err)
	}
	sc := &scratch{fd: mnt, parentFD: parentFD, name: filepath.Base(dir)}
	if err := sc.WriteFile(maskFile, "", 0o400); err != nil {
		sc.Close()
		return nil, err
	}
	return sc, nil
}

func (s *scratch) Close() {
	unix.Close(s.fd)
	if s.parentFD >= 0 {
		mountPath := fmt.Sprintf("/proc/self/fd/%d/%s", s.parentFD, s.name)
		_ = unix.Unmount(mountPath, unix.MNT_DETACH)
		_ = unix.Unlinkat(s.parentFD, s.name, unix.AT_REMOVEDIR)
		unix.Close(s.parentFD)
		s.parentFD = -1
	}
}

func (s *scratch) WriteFile(name, content string, mode uint32) error {
	fd, err := unix.Openat(s.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, mode)
	if err != nil {
		return fmt.Errorf("create scratch %s: %w", name, err)
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, []byte(content)); err != nil {
		return fmt.Errorf("write scratch %s: %w", name, err)
	}
	return nil
}

func (s *scratch) Symlink(name, target string) error {
	if err := unix.Symlinkat(target, s.fd, name); err != nil {
		return fmt.Errorf("symlink scratch %s: %w", name, err)
	}
	return nil
}

// A host rename over a file mount detaches it even in a private mount
// namespace. Give the network files stable names in a private /etc. Clone
// the other top-level entries without copying their contents or following
// symlinks. Recursive clones retain existing submounts, including outer jails.
func mountNetworkFiles(sc *scratch, s *config.Session) error {
	etc, err := os.Open("/etc")
	if err != nil {
		return err
	}
	defer etc.Close()
	entries, err := etc.ReadDir(-1)
	if err != nil {
		return err
	}

	if err := unix.Mkdirat(sc.fd, "etc", 0o755); err != nil {
		return err
	}
	if err := sc.WriteFile("etc/hosts", identity.Hosts(s.Hostname), 0o644); err != nil {
		return err
	}
	generated := map[string]bool{"hosts": true}
	if s.Net == config.NetProxy {
		if err := sc.WriteFile("etc/resolv.conf", "nameserver "+config.TunDNSServer+"\n", 0o644); err != nil {
			return err
		}
		generated["resolv.conf"] = true
	}
	if s.Net != config.NetHost {
		orig, err := os.ReadFile("/etc/nsswitch.conf")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := sc.WriteFile("etc/nsswitch.conf", identity.IsolatedNsswitch(string(orig)), 0o644); err != nil {
			return err
		}
		generated["nsswitch.conf"] = true
	}
	for _, entry := range entries {
		name := entry.Name()
		if generated[name] {
			continue
		}
		path := "etc/" + name
		if entry.IsDir() {
			err = unix.Mkdirat(sc.fd, path, 0o755)
		} else {
			err = sc.WriteFile(path, "", 0o000)
		}
		if err != nil {
			return err
		}
		target := fmt.Sprintf("/proc/self/fd/%d/%s", sc.fd, path)
		err = mountOver(int(etc.Fd()), name, true, target)
		if errors.Is(err, unix.ENOENT) {
			// Removed since ReadDir, e.g. a package manager's temporary file.
			flags := 0
			if entry.IsDir() {
				flags = unix.AT_REMOVEDIR
			}
			err = unix.Unlinkat(sc.fd, path, flags)
		}
		if err != nil {
			return fmt.Errorf("preserve /etc/%s: %w", name, err)
		}
	}
	if err := mountOver(sc.fd, "etc", false, "/etc"); err != nil {
		return err
	}
	// Protect only the new directory and generated files. Cloned submounts
	// keep their original permissions and mount flags.
	return unix.MountSetattr(unix.AT_FDCWD, "/etc", 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
}

// mountOver clones dirfd/path as a detached mount and attaches it at
// target without following a symlink at target (legacy mount(2) always
// follows, which overlays the file a symlinked /etc/localtime points to).
func mountOver(dirfd int, path string, nofollowSrc bool, target string) error {
	flags := uint(unix.OPEN_TREE_CLONE | unix.OPEN_TREE_CLOEXEC | unix.AT_RECURSIVE)
	if nofollowSrc {
		flags |= unix.AT_SYMLINK_NOFOLLOW
	}
	src, err := unix.OpenTree(dirfd, path, flags)
	if err != nil {
		return fmt.Errorf("open_tree %s: %w", path, err)
	}
	defer unix.Close(src)
	if err := unix.MoveMount(src, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("move_mount onto %s: %w", target, err)
	}
	return nil
}

// replaceFile mounts scratch/name over target if target exists.
// Returns (false, nil) when target does not exist.
func (s *scratch) replaceFile(name, target string) (bool, error) {
	if _, err := os.Lstat(target); err != nil {
		return false, nil
	}
	return true, mountOver(s.fd, name, false, target)
}

type clonedBind struct {
	fd     int
	target string
	isDir  bool
}

// cloneBinds takes detached copies of each bind source (made read-only for
// --ro) while the sources are still visible.
func cloneBinds(binds []config.Bind) ([]clonedBind, error) {
	var out []clonedBind
	for _, b := range binds {
		st, err := os.Stat(b.Path)
		if err != nil {
			return nil, fmt.Errorf("bind %s: %w", b.Path, err)
		}
		fd, err := unix.OpenTree(unix.AT_FDCWD, b.Path,
			unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE)
		if err != nil {
			return nil, fmt.Errorf("clone %s: %w", b.Path, err)
		}
		if !b.Writable {
			attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}
			if err := unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &attr); err != nil {
				unix.Close(fd)
				return nil, fmt.Errorf("make %s read-only: %w", b.Path, err)
			}
		}
		out = append(out, clonedBind{fd: fd, target: b.Path, isDir: st.IsDir()})
	}
	return out, nil
}

// attachBinds attaches the clones at their original paths, creating the
// mount point when a mask (e.g. --tmp-home) removed it.
func attachBinds(binds []clonedBind) error {
	for _, b := range binds {
		if _, err := os.Lstat(b.target); err != nil {
			if err := os.MkdirAll(filepath.Dir(b.target), 0o700); err != nil {
				return fmt.Errorf("bind %s: %w", b.target, err)
			}
			if b.isDir {
				err = os.Mkdir(b.target, 0o700)
			} else {
				err = os.WriteFile(b.target, nil, 0o600)
			}
			if err != nil {
				return fmt.Errorf("bind %s: create mount point: %w", b.target, err)
			}
		}
		if err := unix.MoveMount(b.fd, "", unix.AT_FDCWD, b.target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
			return fmt.Errorf("bind %s: %w", b.target, err)
		}
	}
	return nil
}

// mountTmpfs mounts a fresh tmpfs on dir.
func mountTmpfs(dir, mode string) error {
	if err := unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode="+mode); err != nil {
		return fmt.Errorf("mount tmpfs on %s: %w", dir, err)
	}
	return nil
}

// mountSysfs replaces /sys, which lists the network interfaces and MAC
// addresses of the namespace it was mounted from, with one for this session.
// Of the filesystems below it only the cgroup tree is kept: language runtimes
// read their CPU and memory limits there.
func mountSysfs() error {
	const cgroup = "/sys/fs/cgroup"
	fd, cgroupErr := unix.OpenTree(unix.AT_FDCWD, cgroup, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE)
	if cgroupErr == nil {
		defer unix.Close(fd)
	}
	if err := unix.Mount("sysfs", "/sys", "sysfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount sysfs: %w", err)
	}
	if cgroupErr != nil {
		return nil // no cgroup tree to keep
	}
	if err := unix.MoveMount(fd, "", unix.AT_FDCWD, cgroup, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("keep %s: %w", cgroup, err)
	}
	return nil
}
