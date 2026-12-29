# ghostjail / tzspoof

One Linux executable for timezone and hostname spoofing, filesystem masking,
and proxy-only networking. The CLI, namespace setup, D-Bus filtering and network
engine are written in Go. The libc compatibility hooks remain C and are embedded
in the executable; no companion shared library needs to be installed.

## Build and verify

Requirements: Linux >= 5.12 with unprivileged user namespaces, Go >= 1.27.1,
a C compiler, Make, and `/usr/share/zoneinfo`. Proxy network mode also needs
`/dev/net/tun`. Build the embedded library for the same architecture/libc as
the target programs; the Go executable itself uses `CGO_ENABLED=0`.

```bash
make
make test
```

The build produces `bin/ghostjail` and a `bin/tzspoof` compatibility symlink to
that executable. Distribute `bin/ghostjail` alone. The tests require Python >=
3.12; by default Make uses the workspace virtual environment. Override it with
`make PYTHON=/absolute/path/to/venv/bin/python test` if needed.

```bash
# Optional user installation:
make PREFIX=~/.local install
```

## Usage

```bash
# Existing tzspoof syntax, using the same executable:
bin/ghostjail tzspoof tokyo -- date
bin/tzspoof -q -H build-01 utc -- sh -c 'date; hostname'
bin/tzspoof -l Europe
bin/tzspoof -c

# Timezone, hostname and proxy-only networking in one session:
bin/ghostjail -t london -H box-01 -x socks5://127.0.0.1:2080 --direct private

# The same options from ~/.config/ghostjail/work.conf, and a check of that session:
bin/ghostjail -p work
bin/ghostjail doctor -p work

# Offline session with private home, /tmp and /run:
bin/ghostjail --analysis -t ny -H desktop-7 -- /usr/bin/env
```

`bin/ghostjail --help` lists all options, and `bin/ghostjail help examples` shows
commands for common tasks. See also
[the full CLI and operational guide](ghostjail/README.md).

## Behavior and migration

- Timezone spoofing replaces `/etc/localtime`, `/etc/timezone` and distribution
  `ZONE=`/`TIMEZONE=` clock settings inside private mounts, and sets `TZ`.
  Symlinked and regular-file `/etc/localtime` layouts and nested sessions work.
- The Go D-Bus proxy answers `org.freedesktop.timedate1`, refuses time-setting
  changes, scrubs hostnames in replies, and relays unrelated services and Unix
  file descriptors. `--no-bus` disables it; `--private-run` hides all buses.
- `-H` changes the kernel hostname, hostname files and NSS order. With `-H` or
  a private network namespace, `/etc/hosts` contains only localhost entries
  and the optional spoofed name; host mappings are not copied.
- The executable extracts its embedded preload library into a private `0700`
  temporary directory, exposes it read-only inside namespace sessions, and
  removes it when the command exits. This preserves libc timezone hooks and
  OpenSSH compatibility with root-owned files in a user namespace.
- `--no-preload` disables the embedded hooks. `--analysis` also disables them.
  The mount-based timezone and kernel hostname spoofing still work.
- Namespace failures stop the session. Use explicit `tzspoof -e ZONE` or
  `ghostjail --env-only -t ZONE` for environment/preload mode; this does not
  provide namespace isolation, D-Bus filtering or hostname spoofing.
- Namespace sessions set `no_new_privs`; `sudo` and setuid executables cannot
  gain privileges. Environment-only mode does not impose that restriction.

The old standalone C engines and tracked object files have been replaced by
the shared Go implementation under `ghostjail/`. The retained C source is
`ghostjail/internal/preload/source/hooks.c`.

## Limits

This shares the host kernel and is not a VM. IPC namespaces and seccomp
filtering are not implemented. Sessions without host networking and `--analysis`
have their own PID namespace; plain `tzspoof`/`--net host` sessions share the
host's process list. Network namespaces do not isolate Unix sockets: `--net
none`/`proxy` block them separately, completely only on kernels with Landlock
ABI 9, and `--net host` leaves them reachable unless `--private-run` hides `/run`.
System-bus clients that discover the real timedated unique name through other
means can bypass its well-known-name filter. RTC device files and network
identity (DHCP, mDNS, IP reverse DNS) are not rewritten.

## License

MIT.
