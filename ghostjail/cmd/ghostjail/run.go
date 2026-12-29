package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/sabz/ghostjail/internal/busproxy"
	"github.com/sabz/ghostjail/internal/config"
	"github.com/sabz/ghostjail/internal/identity"
	"github.com/sabz/ghostjail/internal/network"
	"github.com/sabz/ghostjail/internal/preload"
	"github.com/sabz/ghostjail/internal/sandbox"
)

// runSession starts the init process in new namespaces, serves its network
// (if any) from the host namespace, and returns the command's exit code.
func runSession(s *config.Session, netOpts network.Options) (int, error) {
	if !s.NoPreload {
		path, cleanup, err := preload.Extract()
		switch {
		case errors.Is(err, preload.ErrNoExecDir):
			if !s.Quiet {
				fmt.Fprintf(os.Stderr, "ghostjail: warning: libc hooks disabled: %v (set TMPDIR to change this)\n", err)
			}
		case err != nil:
			return 125, fmt.Errorf("extract preload: %w", err)
		default:
			defer cleanup()
			s.PreloadPath = path
			if !s.EnvOnly {
				s.Binds = append(s.Binds, config.Bind{Path: filepath.Dir(path)})
			}
		}
	}
	isolatedNet := s.Net != config.NetHost
	if isolatedNet {
		var err error
		if s.HostSockets, err = sandbox.BoundSockets(); err != nil {
			return 125, fmt.Errorf("list host sockets: %w", err)
		}
	}
	if !s.EnvOnly && !s.NoBus && !s.PrivateRun && (s.TZName != "" || s.Hostname != "" || isolatedNet) {
		zone := s.TZName
		if zone == "" && s.Hostname != "" {
			zone = identity.CurrentZone()
		}
		p, err := busproxy.New(zone, s.Hostname, s.MachineID, isolatedNet)
		if err == nil {
			defer p.Close()
			s.BusSocket, s.RealNames = p.Path, p.Names
		} else if !os.IsNotExist(err) {
			if isolatedNet { // without the filter, the bus would reach the host resolver
				s.Hide = append(s.Hide, busproxy.SystemSocket)
			}
			if !s.Quiet {
				fmt.Fprintf(os.Stderr, "ghostjail: warning: system bus proxy unavailable: %v\n", err)
			}
		}
	}
	if s.Hostname != "" && len(s.RealNames) == 0 {
		s.RealNames = busproxy.Hostnames()
	}
	self, err := os.Executable()
	if err != nil {
		return 1, fmt.Errorf("locate own binary: %w", err)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 1, fmt.Errorf("socketpair: %w", err)
	}
	parentEnd := os.NewFile(uintptr(fds[0]), "ghostjail-ctl")
	childEnd := os.NewFile(uintptr(fds[1]), "ghostjail-ctl-child")
	defer parentEnd.Close()
	session, err := sessionFile(s)
	if err != nil {
		childEnd.Close()
		return 1, fmt.Errorf("prepare session: %w", err)
	}
	defer session.Close()

	cloneFlags := uintptr(unix.CLONE_NEWUSER | unix.CLONE_NEWNS)
	if s.Hostname != "" {
		cloneFlags |= unix.CLONE_NEWUTS
	}
	if s.Net != config.NetHost {
		cloneFlags |= unix.CLONE_NEWNET
	}
	if s.PrivatePID {
		cloneFlags |= unix.CLONE_NEWPID
	}
	uid, gid := os.Getuid(), os.Getgid()

	cmd := exec.Command(self, sandbox.InitArg)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{childEnd, session}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: cloneFlags,
		// Same IDs inside: files, prompts and permissions stay as they are.
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		// Exec as a non-zero uid would drop the namespace capabilities the
		// init stage needs (mounts, sethostname, tun/netlink). Ambient caps
		// survive that exec; init clears them before running the command.
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_NET_ADMIN},
	}
	if s.EnvOnly {
		cmd.SysProcAttr = nil
	}

	sigs := sandbox.CatchSignals()
	defer sandbox.KeepForeground()()

	if err := cmd.Start(); err != nil {
		childEnd.Close()
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSPC) {
			return 1, fmt.Errorf("cannot create user namespace (%v); check kernel.unprivileged_userns_clone and user.max_user_namespaces", err)
		}
		return 1, fmt.Errorf("start jail: %w", err)
	}
	childEnd.Close()

	abort := func(err error) (int, error) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 1, err
	}
	c, err := net.FileConn(parentEnd)
	if err != nil {
		return abort(fmt.Errorf("control socket: %w", err))
	}
	conn := c.(*net.UnixConn)
	defer conn.Close()
	engine, err := handshake(conn, netOpts)
	if engine != nil {
		defer engine.Close()
	}
	if err != nil {
		return abort(err)
	}
	relay := cmd.Process.Signal
	if s.PrivatePID { // the child is the session's init, not the command
		relay = func(sig os.Signal) error {
			_, err := conn.Write([]byte{byte(sig.(syscall.Signal))})
			return err
		}
	}
	go sandbox.RelaySignals(sigs, relay)
	return exitCode(cmd.Wait()), nil
}

// sessionFile returns an anonymous in-memory file holding the session. Its
// size is unlimited, unlike a socket message, which long command lines exceed.
func sessionFile(s *config.Session) (*os.File, error) {
	fd, err := unix.MemfdCreate("ghostjail-session", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("memfd_create: %w", err)
	}
	f := os.NewFile(uintptr(fd), "ghostjail-session")
	if err := json.NewEncoder(f).Encode(s); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// handshake receives the tun fd, starts the engine and lets the command run.
// If the child dies during setup it already printed why; the caller then
// reports the child's own exit code.
func handshake(conn *net.UnixConn, netOpts network.Options) (*network.Engine, error) {
	buf := make([]byte, 64)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil || n == 0 {
		return nil, nil // setup failed inside the jail
	}

	var engine *network.Engine
	if string(buf[:n]) == sandbox.MsgTun {
		tunFD, err := parseFD(oob[:oobn])
		if err != nil {
			return nil, err
		}
		if engine, err = network.Start(tunFD, netOpts); err != nil {
			unix.Close(tunFD)
			return nil, err
		}
	}
	// A write error means the child died; Wait reports its status.
	_, _ = conn.Write([]byte(sandbox.MsgGo))
	return engine, nil
}

func parseFD(oob []byte) (int, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil || len(msgs) != 1 {
		return -1, fmt.Errorf("no tun fd received: %v", err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return -1, fmt.Errorf("bad tun fd message: %v", err)
	}
	return fds[0], nil
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	fmt.Fprintf(os.Stderr, "ghostjail: wait: %v\n", err)
	return 1
}
