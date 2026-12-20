# ghostjail

Rootless identity spoofing and network jail for Linux, in one static binary.
It merges `tzspoof` (timezone/hostname spoofing) and `tunjail` (proxy-only
network namespace with a kill switch). Nothing needs root: no `sudo`, no
iptables, no veth pairs. When the session ends, nothing is left behind.

```bash
# Your own tools through the proxy, intranet direct, looking like London:
ghostjail -x socks5://127.0.0.1:2080 --direct private -t london -H box-01

# Run an unknown Linux binary: offline, empty $HOME and /tmp, clean environment:
ghostjail --analysis -t ny -H desktop-7 --ro ./samples -- ./samples/unknown.bin
```

## How it works

```
 host network namespace                       new user/mount/UTS/net namespaces
┌─────────────────────────────────┐          ┌──────────────────────────────────────┐
│ ghostjail (parent)              │  tun fd  │ ghostjail init -> your command        │
│  gVisor TCP/IP stack (tun2socks)│<─────────│  lo + tun0 (198.18.0.1/15): only route│
│  router per connection:         │ SCM_RIGHTS│  /etc/localtime, timezone, hostname, │
│   --direct CIDR -> direct dial  │          │  hosts, nsswitch, machine-id, resolv  │
│   :53 UDP/TCP   -> DNS resolver │          │  replaced by private mounts          │
│   everything else -> --proxy    │          │  no capabilities, no_new_privs=1     │
└─────────────────────────────────┘          └──────────────────────────────────────┘
```

- The child creates `tun0` inside its own network namespace (allowed without
  root inside a user namespace) and passes the file descriptor to the parent.
  The parent stays in the host namespace, so it can reach your local proxy and
  your VPN routes, and runs a userspace TCP/IP stack on that descriptor.
- **Kill switch by construction:** `tun0` is the jail's only interface. If the
  proxy is down, connections fail; nothing can take another route. IPv6 has no
  route at all.
- **Host loopback is not reachable** from the jail (its `127.0.0.1` is its
  own), unlike tunjail, whose DNAT exposed every host loopback port.
- Identity files are replaced with the new mount API (`open_tree`/`move_mount`):
  a symlinked `/etc/localtime` stays a symlink and the real zone files are
  never overlaid.
- The jailed command runs as your UID with **no capabilities** and
  `no_new_privs`, so `sudo`, `su` and setuid/file-capability binaries cannot
  gain privileges.

## Requirements

- Linux >= 5.12 (user namespaces, `open_tree`/`move_mount`, `mount_setattr`),
  with unprivileged user namespaces enabled and `/dev/net/tun` available
- Go >= 1.27.1 and a C compiler to build (the embedded preload hooks are C)

## Build, test, install

```bash
make            # ../bin/ghostjail (CGO_ENABLED=0, with embedded libc hooks)
make test       # go vet, Go unit tests, hermetic integration tests (Python >= 3.12)
make PREFIX=~/.local install
```

The integration tests run `../bin/ghostjail` inside a throwaway namespace with a
fake `/etc` and only use local servers; they do not touch the real network.

Only `../bin/ghostjail` needs to be distributed. A C compiler is needed at build
time; the shared library is embedded and extracted into a private per-session
directory at runtime. The parent removes it after the command exits. Namespace
sessions expose the extracted directory read-only, including with private `/tmp`.

## Usage

```
ghostjail [run] [OPTIONS] [--] [COMMAND [ARGS...]]   (default: $SHELL)
ghostjail zones [FILTER]
ghostjail status
ghostjail version
ghostjail tzspoof [OPTIONS] ZONE [OPTIONS] [--] [COMMAND [ARGS...]]
```

| Option | Meaning |
|---|---|
| `-t, --tz ZONE` | Timezone: alias (`tokyo`, `ny`), name (`Europe/London`) or search term |
| `-H, --hostname NAME` | Hostname via UTS namespace; also `/etc/hostname`, `/etc/hosts` (`127.0.1.1 NAME` first) and `files` first in `nsswitch.conf` |
| `--machine-id ID` | Replace `/etc/machine-id` and `/var/lib/dbus/machine-id`: `random` or 32 hex chars |
| `-n, --net MODE` | `host` (default), `none` (loopback only) or `proxy` (default when `--proxy` is given) |
| `-x, --proxy URL` | Upstream: `socks5://`, `http://`, `ss://`, `socks4://`, `direct://` (no proxy, but jailed and logged), `reject://` (refuse all, log attempts). Default `socks5://127.0.0.1:2080` |
| `--direct CIDR` | Dial these destinations directly from the host network (VPN/intranet). `private` = RFC 1918 ranges. Repeatable |
| `--dns URL` | `https://IP/dns-query` or `udp://IP:53`, repeatable in priority order. Default DoH: `https://1.1.1.1/dns-query`, `https://8.8.8.8/dns-query`. `off` disables |
| `-l, --log FILE` | JSON-lines log of every TCP/UDP connection and DNS query |
| `--private-tmp` | Empty `/tmp`, `/var/tmp` and `/dev/shm` (shared memory is an IPC channel to host processes) |
| `--private-run` | Empty `/run`: hides every host socket (`docker.sock`, system/session D-Bus, ssh/gpg agents, systemd) |
| `--tmp-home` | Empty `$HOME` (hides `~/.ssh`, `~/.kube`, browser profiles, shell history) |
| `--hide PATH` | Mask a file or directory. Repeatable |
| `--ro PATH`, `--rw PATH` | Expose a host path at the same location, even under a hidden `$HOME`/`/tmp` |
| `--clean-env` | Minimal environment (`PATH HOME USER LOGNAME SHELL TERM COLORTERM LANG LANGUAGE LC_*`), no `GHOSTJAIL*`/`TZ` markers |
| `--no-preload` | Disable the embedded libc hooks |
| `--no-bus` | Disable timezone/hostname filtering on the system bus |
| `--hide-logs` | Mask `/var/log` and `/run/log` |
| `--env-only` | Timezone environment/preload mode without namespaces; cannot combine with isolation options |
| `--analysis` | `--net none` (unless `--net`/`--proxy` given), `--private-tmp`, `--private-run`, `--tmp-home`, `--machine-id random`, `--clean-env`, `--no-preload` |
| `-q, --quiet` | No banner or warnings |

Options go before the command; everything after the command (or `--`) is
passed to it untouched.

Both CLIs preserve the command's exit code, including `2`, and return `128+N`
if signal N killed the command. Invalid arguments return `2` in `ghostjail`
and `1` in `tzspoof` or `ghostjail tzspoof`. Other exit codes include `125`
for jail setup failure, `126` when the command cannot execute, and `127`
when the command is missing.

### Faster DNS with UDP port 53

The jail accepts UDP and TCP DNS queries; `--dns` selects the upstream
transport. UDP avoids HTTPS/TLS setup but requires UDP support from the
configured proxy:

```bash
ghostjail -x socks5://127.0.0.1:2080 --dns udp://1.1.1.1:53
```

For a proxy without working UDP, explicitly route the selected resolver
through the host network:

```bash
ghostjail -x socks5://127.0.0.1:2080 \
  --direct 1.1.1.1/32 --dns udp://1.1.1.1:53
```

`--direct 1.1.1.1/32` bypasses the proxy for that IP (all ports); DNS then
uses unencrypted UDP from the host network. Other destinations still follow
the proxy policy. There is no automatic direct fallback.

UDP replies time out after two seconds (proxy association setup can take
longer). Repeat `--dns` to configure another UDP server or a DoH fallback.
Invalid/unrelated replies are ignored; truncated UDP answers retry via TCP
to the same server and follow the same routing policy.

### Multiple DNS servers and failover

Repeat `--dns` to configure primary and backup servers. For direct UDP DNS
with a proxied application session:

```bash
ghostjail -n proxy \
  --direct 1.1.1.1/32 --direct 8.8.8.8/32 \
  --dns udp://1.1.1.1:53 \
  --dns udp://8.8.8.8:53 \
  --dns https://9.9.9.9/dns-query
```

The two explicit IP routes bypass the proxy; the DoH backup above uses the
proxy. Servers are tried in the given order until one returns a usable
answer. Timeouts, connection/HTTP errors, invalid replies and DNS errors
such as `SERVFAIL` and `REFUSED` advance to the next server. `NXDOMAIN` is
returned as a valid negative result without trying another resolver.

The last successful server is tried first on subsequent lookups, avoiding
repeated waits on a failed primary. If it fails, remaining servers are tried
in circular order, including previously failed servers. There are no
background recovery probes. If every server fails, the client gets `SERVFAIL`.
The query budget is ten seconds with time reserved for remaining servers;
UDP reply waits are capped at two seconds per attempt. Proxy UDP association
setup may take longer because the proxy API has its own setup timeout.

Inside the session, verify both client protocols:

```bash
dig api.anthropic.com +tries=1 +time=3 +stats
dig api.anthropic.com +tcp +tries=1 +time=3 +stats
```

### Migrating from tunjail

| tunjail | ghostjail |
|---|---|
| `tunjail_ctl.py up` / `down` / `heal` | not needed: each session builds and removes its own jail |
| `tunjail_ctl.py exec [cmd]` | `ghostjail -x socks5://127.0.0.1:2080 --direct private -- [cmd]` |
| `CORPORATE_SUBNETS` | `--direct private` or `--direct 192.168.113.0/24 --direct ...` |
| DoH DNS proxy daemon | built in (`--dns`) |
| `OUTPUT DROP` kill switch, IPv6 off | built in (single `tun0` route, no IPv6 route) |
| private `/tmp` | `--private-tmp` |
| `status` connectivity checks | `ghostjail status`; `--log FILE` for every connection |

Differences: sessions do not share one jail (each `ghostjail` has its own
stack), and host loopback services are not reachable from inside. A prompt
that checks `IN_TUNJAIL` should check `GHOSTJAIL=1` instead.

### Analysing unknown software

```bash
mkdir -p ~/lab/out
cd ~/lab
ghostjail --analysis -t europe/berlin -H WS-4471 \
  --ro ~/lab/sample --rw ~/lab/out -- ./sample/unknown.bin
```

- Offline by default. To watch what it tries to reach without letting it out:
  `--analysis -x reject:// -l ~/lab/out/net.log` (every connection attempt and
  DNS query is logged and refused). With `-x direct://` or a proxy it gets real
  network access through the jail, still logged.
- The sample sees an empty home, empty `/tmp`, `/var/tmp`, `/dev/shm` and
  `/run` (no Docker socket, D-Bus or agent sockets), no `sudo`, and none of
  your environment variables.
- **Unix sockets ignore network namespaces, and your supplementary groups stay
  effective inside the user namespace.** Without `--private-run`, a jailed
  process in the `docker` group can use `/run/docker.sock`, which is root on
  the host. Never run untrusted code without `--analysis` or `--private-run`.

**Limits.** This is a shared-kernel sandbox, like containers. It is suitable
for triage of Linux binaries; anything you suspect is actual malware (kernel
exploits, VM-aware payloads) belongs in a virtual machine. The jail also does
not isolate processes (`/proc` shows host processes), IPC or seccomp-filter
syscalls.

### Other limits

- A Go system-bus proxy supplies the timezone and scrubs hostnames in replies.
  Other services and Unix FDs are relayed. `--no-bus` exposes the outer bus;
  `--private-run` hides the buses entirely. Time-setting calls to the spoofed
  timedate service are denied.
- Supplementary groups cannot be dropped without root, so group-owned
  devices and files (for example `/dev/kvm` for group `kvm`) stay accessible.
- With `--net none`, `--net proxy`, or `-H`, `/etc/hosts` is a private file
  containing IPv4/IPv6 localhost entries and, with `-H`, `127.0.1.1 NAME`.
  Proxy mode also supplies `/etc/resolv.conf` pointing to `198.18.0.2`.
  A private, read-only top-level `/etc` keeps these files in place even when
  the host atomically replaces its copies. Setup fails if isolation fails.
  Plain `--net host` sessions without `-H` keep the host's `/etc` layout.
- The private directory uses one bind mount per other top-level entry in
  `/etc`. Subdirectories retain their original contents and permissions.
  In-place edits remain visible. Start a new session to pick up additions,
  removals or replacements of top-level entries, including a host resolver
  file replaced while using `-H --net host`.
- DNS answers include AAAA records but the jail has no IPv6 route; programs
  fall back to IPv4.
- `--hide` and `--tmp-home` mask paths, but an already open file descriptor
  passed in from outside stays usable.
- The embedded `libtzspoof.so` (loaded unless `--no-preload`) reports files owned by the
  overflow UID (65534, i.e. host root inside the user namespace) as UID 0, so
  tools like `ssh` accept root-owned config files.

## Layout

```
cmd/ghostjail/       CLI and host-side session (namespaces, handshake, signals)
internal/sandbox/    in-jail init: mounts, hostname, tun0, capability drop, exec
internal/network/    host-side stack: router, UDP/DoH resolver, logging
internal/identity/   timezone resolution, hostname rules, /etc file contents
internal/config/     session settings shared by both sides
internal/busproxy/   Go system D-Bus filtering and hostname scrubbing
internal/preload/    embedded libc hooks (C source under source/)
tests/               hermetic integration tests
```
