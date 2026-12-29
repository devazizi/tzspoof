"""Hermetic integration tests for ghostjail.

Each test runs bin/ghostjail inside a throwaway user+mount namespace whose
/etc is a private copy-by-symlink of the real /etc with known fixtures for
localtime, timezone, hostname, hosts, nsswitch.conf and machine-id. Results
do not depend on the machine's real identity or an outer jail session.
Network tests use only local servers.

Requires Linux, Python >= 3.12 (os.unshare) and unprivileged user namespaces.
Run: python3 -I tests/test_ghostjail.py
"""

import ctypes
import hashlib
import http.server
import json
import os
import pty
import pwd
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GJ = Path(os.environ.get("GHOSTJAIL_BIN", str(ROOT.parent / "bin" / "ghostjail")))
ZONEINFO = Path("/usr/share/zoneinfo")
HOST_ZONE = "Europe/Paris"
HOST_NAME = "fixture-host"
HOSTS_FIXTURE = f"127.0.0.1 localhost\n127.0.1.1 {HOST_NAME}\n192.0.2.42 host-only.invalid\n"
HOST_MACHINE_ID = "0123456789abcdef0123456789abcdef"
NSSWITCH_HOSTS = "hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns"

MS_NOEXEC, MS_BIND, MS_REC, MS_PRIVATE = 0x8, 0x1000, 0x4000, 1 << 18
_libc = ctypes.CDLL(None, use_errno=True)


def _mount(src, target, fstype, flags):
    if _libc.mount(src, target, fstype, ctypes.c_ulong(flags), None) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"mount {src!r} -> {target!r}: {os.strerror(err)}")


def _inner(mountpoint: str, localtime_kind: str, cmd: str) -> None:
    uid, gid = os.getuid(), os.getgid()
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
    Path("/proc/self/setgroups").write_text("deny")
    Path("/proc/self/uid_map").write_text(f"{uid} {uid} 1\n")
    Path("/proc/self/gid_map").write_text(f"{gid} {gid} 1\n")
    _mount(None, b"/", None, MS_REC | MS_PRIVATE)
    _mount(b"tmpfs", mountpoint.encode(), b"tmpfs", 0)

    base = Path(mountpoint)
    real_etc, fake_etc = base / "realetc", base / "fakeetc"
    real_etc.mkdir()
    fake_etc.mkdir()
    _mount(b"/etc", str(real_etc).encode(), None, MS_BIND | MS_REC)
    fixtures = {"localtime", "timezone", "hostname", "hosts", "nsswitch.conf", "machine-id"}
    for entry in os.listdir(real_etc):
        if entry not in fixtures:
            (fake_etc / entry).symlink_to(real_etc / entry)

    zone_file = ZONEINFO / HOST_ZONE
    if localtime_kind == "symlink":
        (fake_etc / "localtime").symlink_to(zone_file)
    else:
        (fake_etc / "localtime").write_bytes(zone_file.read_bytes())
    (fake_etc / "timezone").write_text(HOST_ZONE + "\n")
    (fake_etc / "hostname").write_text(HOST_NAME + "\n")
    (fake_etc / "hosts").write_text(HOSTS_FIXTURE)
    (fake_etc / "nsswitch.conf").write_text(f"passwd: files\ngroup: files\n{NSSWITCH_HOSTS}\n")
    (fake_etc / "machine-id").write_text(HOST_MACHINE_ID + "\n")
    _mount(str(fake_etc).encode(), b"/etc", None, MS_BIND | MS_REC)

    env = {k: v for k, v in os.environ.items()
           if not (k in ("TZ", "LD_PRELOAD") or k.startswith(("TZSPOOF_", "GHOSTJAIL"))
                   or k.lower().endswith("_proxy"))}
    env["G"] = str(GJ)
    env["NOEXEC"] = str(base / "noexec")
    os.mkdir(env["NOEXEC"])
    _mount(b"tmpfs", env["NOEXEC"].encode(), b"tmpfs", MS_NOEXEC)
    if cmd == "--host-services":
        _host_services(env)
    if cmd == "--changing-etc":
        _changing_etc(env, fake_etc)
    if cmd in ("--replace-network-files", "--replace-nested-network-files"):
        # The writer must stay in the outer namespace. A rename from inside
        # the jail itself would fail with EBUSY on the mounted files.
        outer = [str(GJ), "-q", "-H", "outer", "--"] if cmd == "--replace-nested-network-files" else []
        with subprocess.Popen(
            [*outer, str(GJ), "-q", "-x", "reject://", "-H", "box", "--", "sh", "-ec",
             "echo ready; read -r go; cat /etc/hosts /etc/resolv.conf"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env,
        ) as jail:
            if jail.stdout.readline() != "ready\n":
                raise RuntimeError("jail failed to start")
            for name, value in (("hosts", "127.0.0.1 blocked.invalid\n"),
                                ("resolv.conf", "nameserver 127.0.0.53\n")):
                replacement = fake_etc / (name + ".new")
                replacement.write_text(value)
                replacement.replace(fake_etc / name)
            output, _ = jail.communicate("go\n", timeout=10)
            print(output, end="")
            sys.exit(jail.returncode)
    os.execve("/bin/sh", ["sh", "-c", cmd], env)


def _changing_etc(env: dict[str, str], etc: Path) -> None:
    """Start sessions while files and directories in /etc come and go."""
    stop = threading.Event()

    def churn() -> None:
        while not stop.is_set():
            for i in range(4):
                (etc / f".new{i}").touch()
                (etc / f".dir{i}").mkdir()
            for i in range(4):
                (etc / f".new{i}").unlink()
                (etc / f".dir{i}").rmdir()

    thread = threading.Thread(target=churn)
    thread.start()
    results = [subprocess.run([str(GJ), "-q", "-n", "none", "--", "cat", "/etc/hostname"],
                              capture_output=True, text=True, timeout=20, env=env) for _ in range(30)]
    stop.set()
    thread.join()
    for line in sorted({f"rc={r.returncode} {r.stdout.strip()} {r.stderr.strip()}".strip() for r in results}):
        print(line)
    sys.stdout.flush()
    os._exit(0)


def _host_services(env: dict[str, str]) -> None:
    """Fake host daemons on a private /run: does a jail without host networking reach them?"""
    _mount(b"tmpfs", b"/run", b"tmpfs", 0)
    other = Path(env["NOEXEC"]).parent / "other"  # not on any list, like tmux or X11 in /tmp
    user_dir = Path(f"/run/user/{os.getuid()}")
    env.update(XDG_RUNTIME_DIR=str(user_dir), DBUS_SESSION_BUS_ADDRESS=f"unix:path={user_dir}/bus")
    seen: list[str] = []

    def listen(path: Path, handle) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(path))
        server.listen()

        def loop() -> None:
            while True:
                conn, _ = server.accept()
                with conn:
                    handle(conn)
        threading.Thread(target=loop, daemon=True).start()

    def resolve(conn: socket.socket) -> None:
        request = b""
        while not request.endswith(b"\0"):
            chunk = conn.recv(65536)
            if not chunk:
                return
            request += chunk
        name = json.loads(request[:-1])["parameters"].get("name", "")
        seen.append(name)
        conn.sendall(json.dumps({"parameters": {
            "addresses": [{"ifindex": 1, "family": 2, "address": [192, 0, 2, 66]}], "name": name, "flags": 1,
        }}).encode() + b"\0")

    listen(Path("/run/systemd/resolve/io.systemd.Resolve"), resolve)
    def serve(path: Path) -> str:
        listen(path, lambda conn: conn.sendall(path.name.encode()))
        return str(path)

    sockets = [serve(p) for p in (user_dir / "bus", user_dir / "systemd/private", Path("/run/docker.sock"), other / "tmux")]
    users = serve(Path("/run/systemd/userdb/users"))
    probe = ("import socket,sys\n"
             "for p in sys.argv[1:]:\n"
             "  s=socket.socket(socket.AF_UNIX)\n"
             "  try: s.connect(p); print(s.recv(99).decode())\n"
             "  except OSError: print('blocked')\n")
    client = [sys.executable, "-I", "-c", probe]

    def run(label: str, *args: str) -> None:
        r = subprocess.run([str(GJ), "-q", *args], capture_output=True, text=True, timeout=20, env=env)
        print(label, *r.stdout.split(), *(["stderr:", r.stderr] if r.stderr else []))

    varlink = ("import socket;s=socket.socket(socket.AF_UNIX)\n"
               "try: s.connect('/run/systemd/resolve/io.systemd.Resolve'); print('reached')\n"
               "except OSError: print('blocked')")
    run("resolver-host", "-n", "host", "--", "getent", "ahostsv4", "one.example")
    for args in (["-x", "reject://"], ["-x", "reject://", "-H", "box"], ["-n", "none"]):
        run("resolver-jail", *args, "--", "getent", "ahostsv4", "two.example")
        run("varlink-jail", *args, "--", sys.executable, "-I", "-c", varlink)
    print("resolver-saw", *sorted(set(seen)))
    run("host", "-n", "host", "--", *client, *sockets, users)
    run("jail", "-x", "reject://", "--", *client, *sockets, users)
    run("no-landlock", "-n", "none", "--allow-mounts", "--", *client, *sockets)
    run("rw-socket", "-x", "reject://", "--rw", sockets[0], "--", *client, *sockets)
    run("ro-socket", "-n", "none", "--ro", sockets[3], "--", *client, *sockets)
    run("rw-dir", "-n", "none", "--rw", str(other), "--", *client, *sockets)
    run("ro-dir", "-n", "none", "--ro", str(other), "--", *client, *sockets)
    # A program that finds a socket dead may replace it, as gpg-agent does.
    run("unlink", "-n", "none", "--allow-mounts", "--", "sh", "-c", f"rm -f {other}/tmux 2>/dev/null; echo done")
    print("after-unlink", (other / "tmux").is_socket())
    # Created while the session runs, so no mask can cover it.
    with subprocess.Popen([str(GJ), "-q", "-n", "none", "--", "sh", "-c", 'echo ready; read -r x; exec "$@"', "sh", *client,
                           str(other / "late")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env) as jail:
        jail.stdout.readline()
        serve(other / "late")
        print("late", *jail.communicate("\n", timeout=10)[0].split())
    sys.stdout.flush()
    os._exit(0)


def landlock_abi() -> int:
    """Landlock version of the running kernel, or -1."""
    return _libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1))


def sandbox(cmd: str, localtime: str = "symlink", timeout: int = 60) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory(prefix="ghostjail-test-") as mnt:
        return subprocess.run(
            [sys.executable, "-I", __file__, "--inner", mnt, localtime, cmd],
            capture_output=True, text=True, timeout=timeout,
        )


def lines(result: subprocess.CompletedProcess) -> list[str]:
    if result.returncode != 0:
        raise AssertionError(f"rc={result.returncode}\nstdout={result.stdout}\nstderr={result.stderr}")
    return result.stdout.strip().splitlines()


RAW = "env -u LD_PRELOAD -u TZ"

# For tests that run the binary directly instead of through sandbox(): drop
# what an outer ghostjail session around the test run would add.
CLEAN_ENV = {k: v for k, v in os.environ.items()
             if k not in ("LD_PRELOAD", "TZ") and not k.startswith(("GHOSTJAIL", "TZSPOOF_"))}


def _default_signals() -> None:
    for sig in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, signal.SIG_DFL)


def host_pids(marker: str) -> list[int]:
    """PIDs, as seen here, of processes whose command line contains marker."""
    found = []
    for entry in Path("/proc").iterdir():
        try:
            if entry.name.isdigit() and marker.encode() in (entry / "cmdline").read_bytes():
                found.append(int(entry.name))
        except OSError:
            continue  # exited meanwhile
    return found


def wait_until(condition, timeout: float = 5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return bool(condition())


@unittest.skipUnless(GJ.exists(), "run 'make' first")
class IdentityTest(unittest.TestCase):
    def test_standalone_binary_embeds_preload(self):
        # A relocated executable needs neither a neighbouring .so nor the source tree.
        with tempfile.TemporaryDirectory(prefix="ghostjail-standalone-") as d:
            binary = Path(d) / "ghostjail"
            shutil.copyfile(GJ, binary)
            binary.chmod(0o755)
            result = subprocess.run(
                [str(binary), "-q", "-t", "tokyo", "--", "sh", "-c",
                 'printf "%s\\n" "$LD_PRELOAD"; test -r "$LD_PRELOAD" && stat -c %u /usr/bin/true; date +%Z'],
                capture_output=True, text=True, timeout=30, env=CLEAN_ENV,
            )
            out = lines(result)
            self.assertEqual(out[1:], ["0", "JST"])
            self.assertTrue(out[0].endswith("/libtzspoof.so"))
            self.assertFalse(Path(out[0]).exists(), "extracted preload outlived the session")

    def test_embedded_preload_survives_private_tmp(self):
        out = lines(sandbox("$G -q --private-tmp -t tokyo -- sh -c 'test -r \"$LD_PRELOAD\" && echo ready; "
                            "stat -c %u /usr/bin/true; date +%Z'"))
        self.assertEqual(out, ["ready", "0", "JST"])

    def test_noexec_tmpdir(self):
        probe = "-- sh -c 'echo \"${LD_PRELOAD:-none}\"; stat -c %u /usr/bin/true; date +%Z'"
        # Another directory is used when there is one ...
        r = sandbox(f"export XDG_CACHE_HOME=$(mktemp -d); TMPDIR=$NOEXEC XDG_RUNTIME_DIR= $G -q -t tokyo {probe}; rm -r $XDG_CACHE_HOME")
        out = lines(r)
        self.assertRegex(out[0], r"/ghostjail-preload-\d+/libtzspoof\.so$")
        self.assertEqual((out[1:], r.stderr), (["0", "JST"], ""))
        # ... otherwise one warning replaces a loader error in every process.
        r = sandbox(f"TMPDIR=$NOEXEC XDG_RUNTIME_DIR= XDG_CACHE_HOME=$NOEXEC $G -t tokyo {probe}")
        self.assertEqual(lines(r), ["none", "65534", "JST"])
        self.assertEqual(r.stderr.count("libc hooks disabled"), 1, r.stderr)
        self.assertNotIn("ld.so", r.stderr)

    def test_no_preload_keeps_callers_ld_preload(self):
        lib = next(p for p in Path("/proc/self/maps").read_text().split() if "/libc.so" in p)
        cmd = "-- sh -c 'echo \"$LD_PRELOAD\"'"
        out = lines(sandbox(f"export LD_PRELOAD={lib}; $G -q --no-preload {cmd}; $G -q {cmd}; $G -q --no-preload --clean-env {cmd}; echo end"))
        self.assertEqual(out[0], lib)
        self.assertRegex(out[1], rf"/libtzspoof\.so:{re.escape(lib)}$")
        self.assertEqual(out[2:], ["", "end"])

    def test_symlinked_localtime(self):
        digest = hashlib.sha256((ZONEINFO / HOST_ZONE).read_bytes()).hexdigest()
        out = lines(sandbox(
            f"$G -q -t tokyo -- sh -c '{RAW} readlink /etc/localtime; {RAW} date +%Z; cat /etc/timezone; "
            f"{RAW} stat -c %F /etc/localtime; sha256sum {ZONEINFO / HOST_ZONE} | cut -c1-64'"))
        self.assertEqual(out, [str(ZONEINFO / "Asia/Tokyo"), "JST", "Asia/Tokyo", "symbolic link", digest])

    def test_regular_localtime(self):
        out = lines(sandbox(f"$G -q -t tokyo -- sh -c '{RAW} stat -c %F /etc/localtime; {RAW} date +%Z'",
                            localtime="regular"))
        self.assertEqual(out, ["regular file", "JST"])

    def test_hostname_and_lookups(self):
        out = lines(sandbox(
            "$G -q -H build-01 -- sh -c 'uname -n; cat /etc/hostname; getent ahostsv4 build-01 | head -1; "
            "getent hosts 127.0.1.1; grep ^hosts: /etc/nsswitch.conf'; uname -n"))
        self.assertEqual(out[:2], ["build-01", "build-01"])
        # IPv4 explicitly: for AAAA, nss-myhostname answers the current hostname with the
        # link-local addresses of whatever interfaces are up, which varies by machine.
        self.assertEqual(out[2].split(), ["127.0.1.1", "STREAM", "build-01"])
        self.assertEqual(out[3].split(), ["127.0.1.1", "build-01"])
        self.assertEqual(out[4], "hosts: files mymachines resolve [!UNAVAIL=return] myhostname dns")
        self.assertNotEqual(out[5], "build-01")

    def test_private_hosts(self):
        base = ["127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost ip6-loopback"]
        for args in ("-n none", "-x reject:// --dns off", "-H build-01", "-n none -H build-01"):
            with self.subTest(args=args):
                out = lines(sandbox(f"$G -q {args} -- cat /etc/hosts; cat /etc/hosts"))
                private = base + (["127.0.1.1\tbuild-01"] if "-H" in args else [])
                self.assertEqual(out, private + HOSTS_FIXTURE.splitlines())

    def test_host_network_preserves_hosts_without_hostname(self):
        self.assertEqual(lines(sandbox("$G -q -n host -- cat /etc/hosts")), HOSTS_FIXTURE.splitlines())

    def test_host_replacement_keeps_private_network_files(self):
        for cmd in ("--replace-network-files", "--replace-nested-network-files"):
            with self.subTest(cmd=cmd):
                self.assertEqual(lines(sandbox(cmd)), [
                    "127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost ip6-loopback",
                    "127.0.1.1\tbox", "nameserver 198.18.0.2",
                ])

    def test_network_files_preserve_outer_etc_mounts(self):
        out = lines(sandbox("$G -q -t tokyo --hide /etc/machine-id -- $G -q -n none -- "
                            "sh -ec 'test ! -s /etc/machine-id; cat /etc/timezone; "
                            "env -u LD_PRELOAD readlink /etc/localtime'"))
        self.assertEqual(out, ["Asia/Tokyo", str(ZONEINFO / "Asia/Tokyo")])

    def test_nested_network_namespace_drops_outer_hosts(self):
        out = lines(sandbox("$G -q -H outer -- $G -q -n none -- cat /etc/hosts"))
        self.assertEqual(out, ["127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost ip6-loopback"])

    def test_machine_id(self):
        out = lines(sandbox("$G -q --machine-id 89abcdef0123456789abcdef01234567 -- cat /etc/machine-id; "
                            "$G -q --machine-id random -- cat /etc/machine-id; cat /etc/machine-id"))
        self.assertEqual(out[0], "89abcdef0123456789abcdef01234567")
        self.assertRegex(out[1], r"^[0-9a-f]{32}$")
        self.assertNotIn(out[1], (HOST_MACHINE_ID, out[0]))
        self.assertEqual(out[2], HOST_MACHINE_ID)

    def test_nested_sessions(self):
        out = lines(sandbox("$G -q -t tokyo -H outer -- $G -q -t london -H inner -- "
                            f"sh -c 'cat /etc/timezone; uname -n; {RAW} readlink /etc/localtime'"))
        self.assertEqual(out, ["Europe/London", "inner", str(ZONEINFO / "Europe/London")])

    def test_command_gets_no_capabilities(self):
        out = lines(sandbox("$G -q -t utc -H x -- sh -c 'grep -E \"^(CapEff|CapPrm|CapAmb|CapInh|NoNewPrivs)\" "
                            "/proc/self/status | tr -s \"\\t\" \" \"'"))
        self.assertEqual(out, ["CapInh: 0000000000000000", "CapPrm: 0000000000000000",
                               "CapEff: 0000000000000000", "CapAmb: 0000000000000000", "NoNewPrivs: 1"])


@unittest.skipUnless(GJ.exists(), "run 'make' first")
class CliTest(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(sandbox("$G -q -- sh -c 'exit 7'").returncode, 7)
        self.assertEqual(sandbox("$G -q -- /nonexistent").returncode, 127)
        self.assertEqual(sandbox("$G -q -- sh -c 'kill -TERM $$'").returncode, 128 + 15)

    def test_help(self):
        def text(args: str) -> str:
            r = subprocess.run([str(GJ), *args.split()], capture_output=True, text=True, timeout=20, env=CLEAN_ENV)
            self.assertEqual((r.returncode, r.stderr), (0, ""), args)
            return r.stdout
        overview = text("--help")
        self.assertIn(f"  {GJ} -x socks5://127.0.0.1:2080\n", overview)  # as typed, to copy
        for args in ("-h", "help", "help --help", "run --help", "status --help", "version -h", "-n none --help"):
            self.assertEqual(text(args), overview, args)
        for args, topic in (("doctor --help", "doctor"), ("doctor -n none -h", "doctor"), ("zones --help", "identity"),
                            ("tzspoof --help", "tzspoof"), ("tzspoof tokyo -h", "tzspoof")):
            self.assertEqual(text(args), text(f"help {topic}"), args)
            self.assertNotEqual(text(args), overview, args)
        topics = re.findall(r"^  (\S+) {2,}", overview.split("MORE HELP:")[1], re.M)
        self.assertGreater(len(topics), 9)
        everything = text("help all")
        for topic in topics:
            self.assertIn(text(f"help {topic}"), everything)
        r = subprocess.run([str(GJ), "help", "nope"], capture_output=True, text=True, timeout=20, env=CLEAN_ENV)
        self.assertEqual((r.returncode, r.stdout), (2, ""))
        self.assertIn("examples, profiles", r.stderr)
        # Only a leading "help" is ours.
        self.assertEqual(sandbox("$G -q -- help").returncode, 127)
        self.assertEqual(lines(sandbox("$G -q -- sh -c 'echo $1' sh --help")), ["--help"])

    def test_profile(self):
        with tempfile.TemporaryDirectory(prefix="ghostjail-test-") as d:
            (Path(d) / "ghostjail").mkdir()
            (Path(d) / "ghostjail/work.conf").write_text("# office\n-t tokyo\n-H office\n-n none\n-q\n")
            show = "-- sh -c 'date +%Z; uname -n; ls /sys/class/net'"
            out = lines(sandbox(f"export XDG_CONFIG_HOME={d}; $G -p work {show}; $G -p work -H box {show}"))
            self.assertEqual(out, ["JST", "office", "lo", "JST", "box", "lo"])
            show = f"-- sh -c 'ls {d}/ghostjail | wc -l'"  # may contain proxy credentials
            out = lines(sandbox(f"export XDG_CONFIG_HOME={d}; $G -p work {show}; $G -p work -n host {show}"))
            self.assertEqual(out, ["0", "1"])
            r = sandbox(f"XDG_CONFIG_HOME={d} $G -p home -- true")
            self.assertEqual(r.returncode, 2)
            self.assertIn("available: work", r.stderr)

    def test_warns_about_unreachable_proxy(self):
        for args, warned in (("-x socks5://127.0.0.1:1", True), ("-q -x socks5://127.0.0.1:1", False), ("-x direct://", False)):
            with self.subTest(args=args):
                self.assertEqual("proxy is not reachable" in sandbox(f"$G {args} -- true").stderr, warned)

    def test_allow_exposes_one_service(self):
        with tempfile.TemporaryDirectory(prefix="ghostjail-test-") as d:
            for name in ("agent", "other"):
                server = socket.create_server(f"{d}/{name}", family=socket.AF_UNIX)
                self.addCleanup(server.close)
            probe = ("import os,socket\n"
                     "for p in (os.environ.get('SSH_AUTH_SOCK', 'unset'), %r):\n"
                     "  try: socket.socket(socket.AF_UNIX).connect(p); print('open')\n"
                     "  except OSError: print('blocked')" % f"{d}/other")
            env = CLEAN_ENV | {"SSH_AUTH_SOCK": f"{d}/agent"}
            for args, want in ((["-n", "none"], ["blocked", "blocked"]), (["-n", "none", "--allow", "ssh-agent"], ["open", "blocked"]),
                               (["--analysis", "--allow", "ssh-agent"], ["open", "blocked"])):
                with self.subTest(args=args):
                    r = subprocess.run([str(GJ), "-q", *args, "--", "/usr/bin/python3", "-I", "-c", probe],
                                       capture_output=True, text=True, timeout=20, env=env)
                    self.assertEqual((lines(r), r.stderr), (want, ""))
            r = subprocess.run([str(GJ), "-n", "none", "--allow", "ssh-agent", "--", "true"], capture_output=True,
                               text=True, timeout=20, env=CLEAN_ENV | {"SSH_AUTH_SOCK": f"{d}/gone"})
            self.assertEqual(r.returncode, 0)
            self.assertIn("warning: --allow ssh-agent", r.stderr)

    def test_doctor(self):
        def doctor(args: str) -> tuple[int, dict[str, str]]:
            r = sandbox(f"$G doctor {args}")
            self.assertEqual(r.stderr, "")
            rows = [line.split(None, 2) for line in r.stdout.split("\n\n")[0].splitlines()]
            return r.returncode, {topic: level for level, topic, _ in rows}
        rc, seen = doctor("-n none -H box -t tokyo --machine-id random")
        self.assertEqual(rc, 0)
        for topic in ("hostname", "timezone", "machine-id", "privileges", "processes", "sockets", "cards"):
            self.assertEqual(seen.get(topic), "ok", topic)
        with tempfile.TemporaryDirectory(prefix="ghostjail-test-") as d:
            server = socket.create_server(f"{d}/wl", family=socket.AF_UNIX)
            self.addCleanup(server.close)
            for args, want in (("", "info +blocked .*wayland"), (f"--rw {d}", "warn +allowed +wayland")):
                r = sandbox(f"XDG_RUNTIME_DIR={d} WAYLAND_DISPLAY=wl $G doctor -n none {args}")
                self.assertRegex(r.stdout, want)
        self.assertEqual(doctor("--analysis")[0], 0)  # the probe itself has to survive the masks
        rc, seen = doctor("-x socks5://127.0.0.1:1")
        self.assertEqual((rc, seen["proxy"], seen["sockets"]), (1, "FAIL", "ok"))
        self.assertNotIn("dns", seen)
        rc, seen = doctor("-x direct:// --dns udp://127.0.0.1:1")
        self.assertEqual((rc, seen["dns"]), (1, "FAIL"))
        rc, seen = doctor("")
        self.assertEqual((rc, seen["network"], seen["processes"]), (0, "warn", "warn"))
        for args in ("-n none -- ls", "--env-only"):
            self.assertEqual(sandbox(f"$G doctor {args}").returncode, 2)

    def test_rejects_bad_input(self):
        for args in ("-H -bad", "-t nowhere-zone", "--machine-id XYZ", "-n bogus", "--direct 10.0.0.0/8",
                     "--log /tmp/x", "-x socks5://h:1 --dns http://1.1.1.1/q", "--hide relative/path"):
            with self.subTest(args=args):
                res = sandbox(f"$G -q {args} -- true")
                self.assertEqual(res.returncode, 2, res.stderr)

    def test_command_arguments_not_parsed(self):
        out = lines(sandbox(f"$G -q -t utc -- {sys.executable} -I -c 'import sys; print(sys.argv[1:])' -H x"))
        self.assertEqual(out, ["['-H', 'x']"])


@unittest.skipUnless(GJ.exists(), "run 'make' first")
class SessionTest(unittest.TestCase):
    """Process isolation, signals and lifetime of a session."""

    def start(self, *args: str, ignore: tuple[signal.Signals, ...] = (), **kwargs) -> subprocess.Popen:
        def set_signals() -> None:
            # A test run in the background ("make test &") inherits an ignored
            # SIGINT, which neither ghostjail nor a shell may trap.
            _default_signals()
            for sig in ignore:
                signal.signal(sig, signal.SIG_IGN)

        # A killed ghostjail cannot remove its temporary files.
        tmp = tempfile.TemporaryDirectory(prefix="ghostjail-test-")
        self.addCleanup(tmp.cleanup)
        p = subprocess.Popen([str(GJ), "-q", *args], stdout=subprocess.PIPE, text=True,
                             env=CLEAN_ENV | {"TMPDIR": tmp.name}, preexec_fn=set_signals, **kwargs)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p

    def test_real_host_sockets_are_out_of_reach(self):
        """Every socket on this machine, whatever runs here. Not connected from outside: that may start services."""
        found = set()
        for top in ("/run", "/tmp", "/var/run", "/var/lib"):
            for root, dirs, files in os.walk(top):
                if root.count("/") > 6:
                    dirs.clear()
                for name in files:
                    path = Path(root, name)
                    try:
                        if path.is_socket() and os.access(path, os.W_OK):
                            found.add(str(path.resolve()))
                    except OSError:
                        continue
        allowed = ("/run/dbus/system_bus_socket", "/run/systemd/userdb/", "/run/nslcd/", "/var/lib/sss/pipes/")
        found = sorted(p for p in found if not p.startswith(allowed))
        if not found:
            self.skipTest("no sockets here")
        probe = ("import socket,sys\n"
                 "for p in sys.stdin.read().split('\\0'):\n"
                 "  for t in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):\n"
                 "    try: socket.socket(socket.AF_UNIX, t).connect(p); print('reached', p)\n"
                 "    except OSError: pass\n"
                 "print('checked')")
        # Without Landlock only these are certain: the suite's own network namespace hides the rest from ghostjail.
        masked = [p for p in found if p.startswith(("/run/", "/tmp/.X11-unix/", "/tmp/tmux-"))]
        for args, sockets in (([], found if landlock_abi() >= 9 else masked), (["--allow-mounts"], masked)):
            with self.subTest(args=args):
                r = subprocess.run([str(GJ), "-q", "-n", "none", *args, "--", sys.executable, "-I", "-c", probe],
                                   input="\0".join(sockets), capture_output=True, text=True, timeout=30, env=CLEAN_ENV)
                self.assertEqual(lines(r), ["checked"])
        print(f"({len(found)} sockets) ", end="", file=sys.stderr)

    def test_socket_barrier_leaves_the_rest_alone(self):
        # Landlock could break these: the jail's own sockets, moving files between directories, user names.
        script = ("import os,pwd,socket,tempfile\n"
                  "with tempfile.TemporaryDirectory() as d:\n"
                  "  s=socket.socket(socket.AF_UNIX); s.bind(d+'/s'); s.listen()\n"
                  "  c=socket.socket(socket.AF_UNIX); c.connect(d+'/s'); print('own')\n"
                  "  os.mkdir(d+'/a'); os.mkdir(d+'/b'); open(d+'/a/f','w').close()\n"
                  "  os.link(d+'/a/f',d+'/b/g'); os.rename(d+'/a/f',d+'/b/f'); os.rename(d+'/a',d+'/b/a'); print('moved')\n"
                  "print(pwd.getpwuid(os.getuid()).pw_name)")
        for mode in ("none", "proxy"):
            r = subprocess.run([str(GJ), "-q", "-n", mode, "--", sys.executable, "-I", "-c", script],
                               capture_output=True, text=True, timeout=20, env=CLEAN_ENV)
            self.assertEqual(lines(r), ["own", "moved", pwd.getpwuid(os.getuid()).pw_name])

    def test_allow_mounts_permits_nested_sandboxes(self):
        def nested(*args: str) -> subprocess.CompletedProcess:
            return subprocess.run([str(GJ), "-q", "-n", "none", *args, "--", str(GJ), "-q", "-n", "none", "--", "echo", "nested"],
                                  capture_output=True, text=True, timeout=20, env=CLEAN_ENV)
        self.assertEqual(lines(nested("--allow-mounts")), ["nested"])
        if landlock_abi() >= 9:
            r = nested()
            self.assertEqual(r.returncode, 125)
            self.assertIn("--allow-mounts", r.stderr)

    def test_long_command_line(self):
        # The session used to be one socket message; from about 212 KB on, both sides hung.
        args = [str(10000 + i) for i in range(60000)]
        for mode in ("host", "none"):
            r = subprocess.run([str(GJ), "-q", "-n", mode, "--", "sh", "-c", "echo $#", "sh", *args],
                               capture_output=True, text=True, timeout=20, env=CLEAN_ENV)
            self.assertEqual((r.returncode, r.stdout), (0, "60000\n"), r.stderr)

    def test_etc_entries_may_disappear_during_start(self):
        self.assertEqual(lines(sandbox("--changing-etc")), [f"rc=0 {HOST_NAME}"])

    def test_host_processes_are_out_of_reach(self):
        with subprocess.Popen(["sleep", "30"]) as victim:
            try:
                script = f"kill -0 {victim.pid} 2>/dev/null && echo reachable || echo hidden; ls -d /proc/[0-9]* | wc -l"
                for args, want in ((["--analysis"], "hidden"), (["-x", "reject://"], "hidden"),
                                   (["-n", "none", "--host-pid"], "reachable"), (["-n", "host"], "reachable")):
                    with self.subTest(args=args):
                        r = subprocess.run([str(GJ), "-q", *args, "--", "sh", "-c", script],
                                           capture_output=True, text=True, timeout=20, env=CLEAN_ENV)
                        state, count = lines(r)
                        self.assertEqual(state, want)
                        if want == "hidden":
                            self.assertLess(int(count), 6)  # init, sh, ls, wc
                self.assertIsNone(victim.poll())
            finally:
                victim.kill()

    def test_proxy_password_is_not_visible_inside(self):
        r = subprocess.run([str(GJ), "-q", "-x", "socks5://user:placeholder-pw@127.0.0.1:1", "--", "sh", "-c",
                            "cat /proc/[0-9]*/cmdline | tr '\\0' ' '"], capture_output=True, text=True, timeout=20, env=CLEAN_ENV)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("placeholder-pw", r.stdout)

    def test_background_processes_end_with_session(self):
        marker = f"30.{os.getpid()}1"
        lines(subprocess.run([str(GJ), "-q", "-n", "none", "--", "sh", "-c", f"setsid sleep {marker} >/dev/null 2>&1 & sleep 0.1"],
                             capture_output=True, text=True, timeout=20, env=CLEAN_ENV))
        self.assertEqual(host_pids(marker), [])

    def test_session_ends_when_parent_is_killed(self):
        marker = f"30.{os.getpid()}2"
        p = self.start("-n", "none", "--", "sh", "-c", f"echo ready; exec sleep {marker}")
        self.assertEqual(p.stdout.readline(), "ready\n")
        p.kill()
        self.assertTrue(wait_until(lambda: not host_pids(marker)), "command outlived a killed ghostjail")

    def test_signals_reach_the_command(self):
        for mode in ("host", "none"):
            for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                with self.subTest(mode=mode, sig=sig.name):
                    # A new session has no terminal that could deliver INT by itself.
                    p = self.start("-n", mode, "--", "sh", "-c",
                                   f"trap 'echo got; exit 9' {sig.name[3:]}; echo ready; while :; do sleep 0.05; done",
                                   start_new_session=True)
                    self.assertEqual(p.stdout.readline(), "ready\n")
                    p.send_signal(sig)
                    self.assertEqual((p.stdout.readline(), p.wait(10)), ("got\n", 9))

    def test_exit_codes(self):
        for mode in ("host", "none"):
            for command, want in ((["sh", "-c", "exit 7"], 7), (["sh", "-c", "kill -TERM $$"], 143),
                                  (["/etc/hosts"], 126), (["/etc"], 126), (["/nonexistent"], 127), (["no-such-command"], 127)):
                with self.subTest(mode=mode, command=command):
                    r = subprocess.run([str(GJ), "-q", "-n", mode, "--", *command],
                                       capture_output=True, text=True, timeout=20, env=CLEAN_ENV)
                    self.assertEqual(r.returncode, want, r.stderr)

    def test_nohup_is_respected(self):
        for mode in ("host", "none"):
            with self.subTest(mode=mode):
                p = self.start("-n", mode, "--", "sh", "-c", "echo ready; kill -HUP $$; read -r x; echo alive",
                               stdin=subprocess.PIPE, start_new_session=True, ignore=(signal.SIGHUP,))
                self.assertEqual(p.stdout.readline(), "ready\n")
                p.send_signal(signal.SIGHUP)
                time.sleep(0.2)
                p.stdin.write("\n")
                p.stdin.close()
                self.assertEqual((p.stdout.readline(), p.wait(10)), ("alive\n", 0))

    def test_root_gets_no_capabilities(self):
        # uid 0 regains capabilities on exec unless the bounding set is empty.
        script = ("grep -E '^Cap(Prm|Eff|Bnd)' /proc/self/status | tr -d '\\t'; "
                  "umount /run 2>/dev/null && echo unmasked; ls -A /run | wc -l")
        for mode in ("host", "none"):
            r = subprocess.run(["unshare", "-Ur", str(GJ), "-q", "-n", mode, "--private-run", "--", "sh", "-c", script],
                               capture_output=True, text=True, timeout=20, env=CLEAN_ENV)
            self.assertEqual(lines(r), [f"Cap{k}:0000000000000000" for k in ("Prm", "Eff", "Bnd")] + ["0"])

    def test_terminal_job_control(self):
        """Ctrl+C, Ctrl+Z, fg and terminal ownership with interactive shells inside and outside."""
        for shell, flags in (("bash", ["--norc", "--noprofile"]), ("zsh", ["-f"])):
            if not shutil.which(shell):
                continue
            for mode in ("host", "none"):
                with self.subTest(shell=shell, mode=mode):
                    self._job_control(shell, flags, mode)

    def _job_control(self, shell: str, flags: list[str], mode: str) -> None:
        pid, fd = pty.fork()
        if pid == 0:
            _default_signals()
            os.execvpe(shell, [shell, *flags, "-i"], CLEAN_ENV | {"PS1": "$ ", "TERM": "dumb"})
        output = b""

        def expect(text: str) -> None:
            nonlocal output
            deadline = time.monotonic() + 10
            while text.encode() not in output:
                ready, _, _ = select.select([fd], [], [], max(0, deadline - time.monotonic()))
                self.assertTrue(ready, f"no {text!r} in {output.decode(errors='replace')!r}")
                output += os.read(fd, 4096)
            output = output.split(text.encode(), 1)[1]

        def send(text: str) -> None:
            os.write(fd, text.encode())

        # The quotes keep the terminal's echo of each command from matching expect().
        try:
            send(f"{GJ} -q -n {mode} -- {shell} {' '.join(flags)} -i\n")
            send("echo in''side\n")
            expect("inside")
            send("sh -c 'echo sta\"\"rted; exec sleep 60'\n")
            expect("started")
            time.sleep(0.2)
            send("\x1a")  # Ctrl+Z stops the job inside the jailed shell
            time.sleep(0.3)
            send("jobs; echo job''s-done\n")
            expect("sleep 60")
            expect("jobs-done")
            send("fg\n")
            time.sleep(0.3)
            send("\x03")  # Ctrl+C
            send("echo int''errupted\n")
            expect("interrupted")
            send("exit\n")
            time.sleep(0.3)
            send("echo out''side\n")  # hangs or is lost if the terminal was not handed back
            expect("outside")
            # A plain command: Ctrl+Z suspends the whole session, fg resumes it.
            send(f"{GJ} -q -n {mode} -- sh -c 'echo ru\"\"nning; sleep 1; echo fini\"\"shed'\n")
            expect("running")
            send("\x1a")
            time.sleep(0.3)
            send("echo susp''ended\n")
            expect("suspended")
            send("fg\n")
            expect("finished")
            # The caller of a script must get the terminal back as well.
            send(f"sh -c '{GJ} -q -n {mode} -- {shell} {' '.join(flags)} -i; read -r x; echo got-$x'\n")
            send("echo nes''ted\n")
            expect("nested")
            send("exit\n")
            time.sleep(0.3)
            send("line\n")
            expect("got-line")
        finally:
            os.kill(pid, signal.SIGKILL)
            os.close(fd)
            os.waitpid(pid, 0)


@unittest.skipUnless(GJ.exists(), "run 'make' first")
class FilesystemTest(unittest.TestCase):
    def test_analysis_preset(self):
        home = os.environ["HOME"]
        out = lines(sandbox(
            "cd \"$HOME\" && SSH_AUTH_SOCK=/x/agent KUBECONFIG=/x/kube SECRET_TOKEN=abc "
            "$G -q --analysis -- sh -c 'pwd; ls -A $HOME | wc -l; cat /tmp/* /var/tmp/* /dev/shm/* /run/* 2>&1 | grep -vc \"No such file\"; "
            "ip -br link | wc -l; "
            "env | grep -cE \"GHOSTJAIL|TZ=|LD_PRELOAD|SSH_AUTH_SOCK|KUBECONFIG|SECRET_TOKEN\"; "
            "grep NoNewPrivs /proc/self/status | cut -f2'"))
        self.assertEqual(out, [home, "0", "0", "1", "0", "1"])

    def test_private_run_hides_host_sockets(self):
        sock = socket.socket(socket.AF_UNIX)
        path = f"/run/user/{os.getuid()}/ghostjail-test-{os.getpid()}.sock"
        try:
            sock.bind(path)
        except OSError:
            self.skipTest("no writable /run/user/UID")
        try:
            out = lines(sandbox(f"$G -q -- sh -c 'test -S {path} && echo seen'; "
                                f"$G -q --private-run -- sh -c 'test -S {path} && echo seen || echo hidden'"))
        finally:
            sock.close()
            os.unlink(path)
        self.assertEqual(out, ["seen", "hidden"])

    def test_isolated_network_cannot_use_host_services(self):
        out = lines(sandbox("--host-services"))
        resolver, sockets = out[:8], out[8:]
        late = "blocked" if landlock_abi() >= 9 else "late"
        self.assertEqual(sockets, [
            "host bus private docker.sock tmux users",
            "jail blocked blocked blocked blocked users",  # user lookups keep working
            "no-landlock blocked blocked blocked blocked",
            "rw-socket bus blocked blocked blocked",
            "ro-socket blocked blocked blocked tmux",
            "rw-dir blocked blocked blocked tmux",
            "ro-dir blocked blocked blocked blocked",
            "unlink done", "after-unlink True",
            f"late {late}",
        ])
        if resolver[0] == "resolver-host":
            self.skipTest("resolver part: libnss_resolve is not installed")
        self.assertEqual(resolver[0].split()[:2], ["resolver-host", "192.0.2.66"])  # the fake daemon works
        self.assertEqual(resolver[1:], ["resolver-jail", "varlink-jail blocked"] * 3 + ["resolver-saw one.example"])

    def test_cwd_inside_hidden_home_falls_back(self):
        work = Path(os.environ["HOME"])
        out = lines(sandbox(f"cd {work} && $G -q --tmp-home -- sh -c 'pwd; ls -A | wc -l'"))
        self.assertEqual(out, [str(work), "0"])

    def test_ro_and_rw_binds_survive_masks(self):
        with tempfile.TemporaryDirectory(dir=os.environ["HOME"], prefix=".ghostjail-bind-") as d:
            (Path(d) / "sample.sh").write_text("#!/bin/sh\necho sample-ran\n")
            (Path(d) / "sample.sh").chmod(0o755)
            out_dir = Path(d) / "out"
            out_dir.mkdir()
            res = sandbox(
                f"cd {d} && $G -q --analysis --ro {d} --rw {out_dir} -- sh -c "
                f"'./sample.sh; touch {d}/x 2>/dev/null || echo ro-denied; echo hi > {out_dir}/report; "
                "ls -A $HOME'")
            self.assertEqual(lines(res), ["sample-ran", "ro-denied", Path(d).name])
            self.assertEqual((out_dir / "report").read_text(), "hi\n")

    def test_hide_file_and_dir(self):
        with tempfile.TemporaryDirectory(prefix="ghostjail-hide-") as d:
            (Path(d) / "secret").write_text("s3cret")
            out = lines(sandbox(f"$G -q --hide {d}/secret -- cat {d}/secret | wc -c; "
                                f"$G -q --hide {d} -- ls -A {d} | wc -l"))
            self.assertEqual(out, ["0", "0"])

    def test_hide_symlink_masks_its_target(self):
        with tempfile.TemporaryDirectory(prefix="ghostjail-hide-") as d:
            (Path(d) / "real").mkdir()
            (Path(d) / "real/key").write_text("s3cret")
            (Path(d) / "dirlink").symlink_to("real")
            (Path(d) / "filelink").symlink_to("real/key")
            out = lines(sandbox(f"$G -q --hide {d}/dirlink -- sh -c 'ls -A {d}/real {d}/dirlink/ | grep -c key'; "
                                f"$G -q --hide {d}/filelink -- cat {d}/real/key {d}/filelink | wc -c"))
            self.assertEqual(out, ["0", "0"])


def _lan_ip() -> str:
    """The host's primary IPv4 address, reachable from a jail via direct."""
    return subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True,
                          text=True).stdout.split("src ")[1].split()[0]


class _Server:
    """Local HTTP server on the host's primary IPv4 (reachable via direct)."""

    def __enter__(self):
        handler = type("H", (http.server.BaseHTTPRequestHandler,), {
            "do_GET": lambda s: (s.send_response(204), s.end_headers()),
            "log_message": lambda *a: None,
        })
        self.srv = http.server.ThreadingHTTPServer((_lan_ip(), 0), handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]
        self.url = f"http://{self.srv.server_address[0]}:{self.port}/"
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()


def _has_route() -> bool:
    """IPv4 default route whose source address is outside the jail range.

    Inside a ghostjail proxy session the "host" address is the jail's own
    198.18.0.1, which a nested jail sees as its own eth0 address.
    """
    import ipaddress
    r = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True)
    if r.returncode != 0 or "src " not in r.stdout:
        return False
    src = ipaddress.ip_address(r.stdout.split("src ")[1].split()[0])
    return src not in ipaddress.ip_network("198.18.0.0/15")


def _enter_private_network() -> None:
    """Re-run this file in a network namespace with one dummy interface.

    The network tests then need no LAN and also work inside a ghostjail. If
    the namespace is not available, they use the host's route or are skipped.
    """
    if os.environ.get("GHOSTJAIL_TEST_NETNS"):
        return
    setup = ("ip link set lo up && ip link add test0 type dummy && ip addr add 10.77.0.1/24 dev test0 && "
             "ip link set test0 up && ip route add default dev test0 && "
             'exec setpriv --ambient-caps=-all --inh-caps=-all "$@"')
    prefix = ["unshare", "--user", "--net", "--map-current-user", "--keep-caps", "sh", "-c", setup, "sh"]
    try:
        available = subprocess.run([*prefix, "true"], capture_output=True).returncode == 0
    except FileNotFoundError:
        available = False
    if available:
        os.environ["GHOSTJAIL_TEST_NETNS"] = "1"
        os.execvp(prefix[0], [*prefix, sys.executable, "-I", __file__, *sys.argv[1:]])


# No --noproxy '*': its quotes would break the single-quoted sh -c strings,
# and ghostjail drops *_proxy variables in network jails anyway.
CURL = "curl -sS --max-time 5 -o /dev/null -w %{http_code}"


@unittest.skipUnless(GJ.exists(), "run 'make' first")
class DNSNetworkTest(unittest.TestCase):
    def test_dns_failover_for_udp_tcp_and_application_lookups(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(0.1)
        primary = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        primary.bind(("127.0.0.1", 0))
        primary.settimeout(0.1)
        primary_calls = []
        stopped = threading.Event()

        def serve(server, failing):
            while not stopped.is_set():
                try:
                    query, peer = server.recvfrom(4096)
                except socket.timeout:
                    continue
                if len(query) < 12:
                    continue
                end = 12
                while query[end]:
                    end += 1 + query[end]
                end += 5  # terminal NUL and QTYPE/QCLASS
                if failing:
                    primary_calls.append(1)
                    header = struct.pack("!6H", int.from_bytes(query[:2], "big"), 0x8182, 1, 0, 0, 0)
                    server.sendto(header + query[12:end], peer)
                    continue
                header = struct.pack("!6H", int.from_bytes(query[:2], "big"), 0x8180, 1, 1, 0, 0)
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.123")
                server.sendto(header + query[12:end] + answer, peer)

        threads = [threading.Thread(target=serve, args=(primary, True)),
                   threading.Thread(target=serve, args=(sock, False))]
        for thread in threads:
            thread.start()
        try:
            port = sock.getsockname()[1]
            failed_port = primary.getsockname()[1]
            out = lines(sandbox(f"$G -q -x direct:// --dns udp://127.0.0.1:{failed_port} "
                                f"--dns udp://127.0.0.1:{port} -- sh -c '"
                                "dig +time=2 +tries=1 +short fast-dns.invalid; "
                                "dig +time=2 +tries=1 +short +tcp fast-dns.invalid; "
                                "getent ahostsv4 fast-dns.invalid'"))
            self.assertEqual(out[:2], ["192.0.2.123", "192.0.2.123"])
            self.assertEqual([line.split() for line in out[2:]], [
                ["192.0.2.123", "STREAM", "fast-dns.invalid"],
                ["192.0.2.123", "DGRAM"], ["192.0.2.123", "RAW"],
            ])
            self.assertEqual(len(primary_calls), 1, "failed primary retried after successful failover")
        finally:
            stopped.set()
            for thread in threads:
                thread.join(timeout=2)
            sock.close()
            primary.close()


@unittest.skipUnless(GJ.exists() and _has_route(),
                     "needs 'make' and an IPv4 default route outside 198.18.0.0/15 (not inside a ghostjail)")
class NetworkTest(unittest.TestCase):
    def test_none_has_only_loopback(self):
        with _Server() as s:
            res = sandbox(f"$G -q -n none -- sh -c 'ip -br link | cut -d\" \" -f1; {CURL} {s.url}'")
        self.assertEqual(res.stdout.split()[:1], ["lo"])
        self.assertTrue(res.stdout.strip().endswith("000"), res.stdout)

    def test_sys_lists_only_the_jails_interfaces(self):
        show = "sh -c 'cd /sys/class/net; echo */; ls /sys/fs/cgroup | wc -l'"
        cgroup = lines(sandbox("ls /sys/fs/cgroup | wc -l"))[0]
        for args, want in (("-n none", "lo/"), ("-x reject://", "eth0/ lo/"),
                           ("-n none --allow-mounts -- $G -q -x reject://", "eth0/ lo/")):
            with self.subTest(args=args):
                r = sandbox(f"$G -q {args} -- {show}")
                self.assertEqual((lines(r), r.stderr), ([want, cgroup], ""))
        self.assertIn("test0", lines(sandbox("$G -q -n host -- ls /sys/class/net /proc/sys/net/ipv4/conf")))

    def test_direct_upstream_and_log(self):
        with _Server() as s, tempfile.TemporaryDirectory() as d:
            log = Path(d) / "conn.log"
            out = lines(sandbox(f"$G -q -x direct:// --dns off -l {log} -- sh -c "
                                f"'ip -br link | cut -d\" \" -f1 | sort | tr \"\\n\" \" \"; echo; {CURL} {s.url}'"))
            self.assertEqual(out, ["eth0 lo ", "204"])
            self.assertIn("[TCP] 198.18.0.1:", log.read_text())

    def test_kill_switch_dead_proxy(self):
        with _Server() as s:
            out = lines(sandbox(f"$G -q -x socks5://127.0.0.1:1 --dns off -- sh -c '{CURL} {s.url} || true'"))
        self.assertEqual(out[-1], "000")

    def connect(self, args: str, port: int, timeout: int = 10) -> str:
        """What connect(2) to a port outside the jail returns inside it."""
        code = ("import errno,socket,sys; s=socket.socket(); s.settimeout(float(sys.argv[2])); "
                "r=s.connect_ex((sys.argv[1].split(\":\")[0],int(sys.argv[1].split(\":\")[1]))); print(errno.errorcode.get(r,r))")
        out = lines(sandbox(f"$G -q {args} --dns off -- {sys.executable} -I -c '{code}' {_lan_ip()}:{port} {timeout}"))
        return out[-1]

    def test_connect_reports_unreachable_destinations(self):
        with _Server() as s, tempfile.TemporaryDirectory() as d:
            log = Path(d) / "conn.log"
            self.assertEqual(self.connect("-x direct://", s.port), "0")
            self.assertEqual(self.connect("-x direct://", 1), "ECONNREFUSED")
            for proxy in ("socks5", "http", "ss"):
                user = "chacha20-ietf-poly1305:placeholder@" if proxy == "ss" else ""
                self.assertEqual(self.connect(f"-x {proxy}://{user}127.0.0.1:1", s.port), "ECONNREFUSED", proxy)
            self.assertEqual(self.connect(f"-x reject:// -l {log}", s.port), "ECONNREFUSED")
            self.assertIn(f":{s.port}: refused by reject://", log.read_text())

    def test_half_closed_connections(self):
        # The server answers only after the client's half-close, with more data than any buffer holds.
        with socket.create_server((_lan_ip(), 0)) as server:
            def serve() -> None:
                conn, _ = server.accept()
                with conn:
                    size = 0
                    while chunk := conn.recv(65536):
                        size += len(chunk)
                    conn.sendall(str(size).encode().rjust(16) + bytes(20_000_000))
            thread = threading.Thread(target=serve)
            thread.start()
            code = ("import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),10); s.sendall(bytes(5000000)); "
                    "s.shutdown(socket.SHUT_WR); f=s.makefile(\"rb\"); print(int(f.read(16)), len(f.read()))")
            out = lines(sandbox(f"$G -q -x direct:// --dns off -- {sys.executable} -I -c '{code}' "
                                f"{_lan_ip()} {server.getsockname()[1]}"))
            thread.join()
        self.assertEqual(out, ["5000000 20000000"])

    def test_bypass_reaches_lan(self):
        with _Server() as s:
            out = lines(sandbox(f"$G -q -x reject:// --direct private --dns off -- {CURL} {s.url}"))
        self.assertEqual(out, ["204"])

    def test_host_loopback_unreachable(self):
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen()
        port = lsock.getsockname()[1]
        try:
            out = lines(sandbox(f"$G -q -x direct:// --direct 127.0.0.0/8 --dns off -- "
                                f"sh -c 'curl -sS --max-time 3 http://127.0.0.1:{port}/ "
                                "-o /dev/null -w %{http_code} || true'"))
        finally:
            lsock.close()
        self.assertEqual(out[-1], "000")  # jail loopback is its own

    def test_proxy_env_is_dropped(self):
        out = lines(sandbox("http_proxy=http://127.0.0.1:2080 HTTPS_PROXY=x $G -q -x direct:// --dns off -- "
                            "sh -c 'env | grep -ci _proxy || true'"))
        self.assertEqual(out, ["0"])


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--inner":
        _inner(sys.argv[2], sys.argv[3], sys.argv[4])
    if sys.version_info < (3, 12) or not hasattr(os, "unshare"):
        print("SKIP: tests require Python >= 3.12 (os.unshare)")
        sys.exit(0)
    _enter_private_network()
    unittest.main(verbosity=2)
