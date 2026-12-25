#!/bin/sh
# Check the installed helper's shebang, imports, broker and private pipes.
# Only the read-only runtime, staged code and a scripted client are mounted.
set -eu
python3 -B - "$@" <<'PY'
import os
from pathlib import Path
import select
import subprocess
import sys
import sysconfig
import tempfile
from frontforti.storage import request_bytes
from frontforti import bridge, config  # load the same runtime libraries as the helper

if len(sys.argv) == 2:
    stage = Path(sys.argv[1]).resolve(strict=True)
else:
    temp = tempfile.TemporaryDirectory()
    stage = Path(temp.name)
    subprocess.run(["make", f"DESTDIR={stage}", "install"], stdout=subprocess.DEVNULL, check=True)

stdlib = sysconfig.get_path("stdlib")
libraries = []
for line in Path("/proc/self/maps").read_text().splitlines():
    path = Path(line.split()[-1])
    if path.parent == Path("/usr/lib") and ".so" in path.name:
        for lib in path.parent.glob(path.name.split(".so")[0] + ".so*"):
            if lib.resolve() == path and str(lib) not in libraries[2::3]:
                libraries.extend(["--ro-bind", str(path), str(lib)])
cmd = [
    "bwrap", "--unshare-all", "--die-with-parent", "--uid", "0", "--gid", "0",
    "--ro-bind", "/usr/lib", "/lib", "--ro-bind", "/usr/lib64", "/lib64",
    "--ro-bind", stdlib, stdlib, *libraries,
    "--ro-bind", str(Path("/usr/bin/python3").resolve()), "/usr/bin/python3",
    "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--clearenv",
    "--ro-bind", str(stage / "usr/lib/frontforti"), "/usr/lib/frontforti",
    "--ro-bind", os.path.abspath("tests/client.py"), "/usr/bin/openfortivpn",
    "/usr/lib/frontforti/bridge.py",
]
with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as p:
    try:
        for expected, reply in [
            (f"ready {config.PROTOCOL}", request_bytes({"host": "vpn.test", "username": "test", "no-ftm-push": "1"})),
            ("password", b"fixture-secret\n"), ("gateway", None), ("warning", None),
            ("otp", b"420000\n"), ("authenticated", None), ("allocated", None),
            ("interface", None), ("up", None),
        ]:
            assert select.select([p.stdout], [], [], 4)[0], expected
            line = p.stdout.readline().decode().strip()
            assert line == expected, (line, expected)
            if reply:
                p.stdin.write(reply)
    finally:
        p.stdin.close()
        p.wait(timeout=18)
    assert p.returncode == 0, p.returncode
    print("Staged broker, prompts and disconnect passed")

with tempfile.TemporaryDirectory() as directory:
    conf = Path(directory) / "office.conf"
    conf.write_text("host = vpn.test\nport = 8443\nusername = test\nmin-tls = 1.1\n"
                    "pppd-call = office\npppd-log = /var/log/frontforti-test.log\n")
    conf.chmod(0o600)
    peer = Path(directory) / "peer"
    peer.write_text("# Stand-in PPP peer, never invoked")
    command = cmd[:-1] + ["--ro-bind", directory, "/etc/openfortivpn",
                          "--ro-bind", str(peer), "/etc/ppp/peers/office",
                          "--dir", "/var/log", cmd[-1]]
    for approve in (False, True):
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as p:
            try:
                assert p.stdout.readline() == f"ready {config.PROTOCOL}\n".encode()
                p.stdin.write(request_bytes({"auth": "system", "system": conf.name}))
                assert p.stdout.readline() == b"managed vpn.test 8443 legacy hooks logging\n"
                assert not select.select([p.stdout], [], [], .2)[0]
                if approve:
                    p.stdin.write(b"continue\n")
                    assert p.stdout.readline() == b"password\n"
            finally:
                p.stdin.close()
                p.wait(timeout=18)
            if not approve:
                assert p.stdout.read() == b""
    print("Managed configuration approval and cancellation passed")
    # The real isolated entry point must reject unsafe options before a
    # consent prompt or connection. These values exist only in the fixture.
    def rejected():
        result = subprocess.run(command, input=request_bytes({"auth": "system", "system": conf.name}),
                                capture_output=True, timeout=5)
        assert result.returncode == 1
        assert result.stdout == f"ready {config.PROTOCOL}\ninvalid\n".encode()
        assert not result.stderr
    conf.write_text("host = vpn.test\nusername = test\npassword = fixture-only\n")
    conf.chmod(0o644)
    rejected()
    conf.chmod(0o600)
    conf.write_text("host = vpn.test\nusername = test\npppd-call = office\n")
    peer.chmod(0o666)
    rejected()
    conf.write_text("host = vpn.test\nusername = test\npppd-log = /tmp/invalid.log\n")
    rejected()
    conf.write_text("host = vpn.test\nusername = test\nport = 443\nport = 8443\n")
    rejected()
    print("Managed file, peer, log and duplicate option rejection passed")
PY
