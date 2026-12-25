"""Two real processes and a scripted VPN client. Always launch a private session bus."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from frontforti.storage import Settings


if __name__ != "__main__":
    raise ImportError("Run python3 -B -m tests.check_commands")
if sys.argv[1:] != ["--isolated"]:
    os.execlp("dbus-run-session", "dbus-run-session", "--", sys.executable, "-B",
              "-m", "tests.check_commands", "--isolated")


def cli(*arguments, success=True):
    result = subprocess.run([sys.executable, "-B", "-m", "frontforti", *arguments],
                            capture_output=True, text=True, timeout=6)
    assert result.returncode == (0 if success else 1), (arguments, result.stderr)
    return result.stdout.strip()


def wait_status(expected):
    for _ in range(20):
        actual = cli("--status")
        if actual == expected:
            return
        time.sleep(0.05)
    raise AssertionError((expected, actual))


with tempfile.TemporaryDirectory() as root:
    os.environ.update(XDG_CONFIG_HOME=root, QT_QPA_PLATFORM="offscreen")
    Settings(profiles=[{"host": "vpn.invalid", "name": "Example", "auth": "cert",
                        "user-cert": "pkcs11:token=test"}]).save()
    assert cli("--list-profiles") == "Example"
    assert cli("--status") == "disconnected"
    client = str(Path(__file__).with_name("client.py").absolute())
    script = """
import sys
from frontforti import __main__, session
path = sys.argv[1]
session.launch_command = lambda profile: [sys.executable, "-B", "-m", "tests.worker", path]
sys.argv = ["frontforti", "--minimized"]
sys.exit(__main__.main())
"""
    with subprocess.Popen([sys.executable, "-B", "-c", script, client]) as process:
        try:
            time.sleep(0.6)
            cli("--connect", "Missing", success=False)
            cli("--connect", "Example")
            wait_status("connected")
            cli("--connect", "Example", success=False)
            cli("--disconnect")
            wait_status("disconnected")
            cli()
            print("D-Bus CLI integration passed")
        finally:
            process.terminate()
            process.wait(timeout=5)
