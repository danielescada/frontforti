"""Linux pppd reference build. The optional real parser test never supplies a host."""

from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import unittest

from frontforti import bridge, config


BASE = {"host": "vpn.invalid", "port": "443"}
DIRECT = {
    "username": "fixture", "realm": "staff", "otp-prompt": "Token", "otp-delay": "5",
    "no-ftm-push": "1", "sni": "vpn.invalid", "set-routes": "1", "half-internet-routes": "1",
    "set-dns": "1", "use-resolvconf": "1", "pppd-use-peerdns": "0", "pppd-accept-remote": "1",
    "pppd-ipparam": "vpn", "pppd-ifname": "ppp1", "persistent": "5", "min-tls": "1.2",
    "cipher-list": "HIGH", "trusted-cert": "ab" * 32, "ca-file": "/fixture/ca",
    "user-cert": "/fixture/cert", "user-key": "/fixture/key",
}
SAML = {"auth": "saml", "saml-login": "8020"}
FILE_ONLY = {"user-agent": "Test", "hostcheck": "fixture", "check-virtual-desktop": "fixture"}
ALIASES = {"no-routes": "set-routes", "no-dns": "set-dns", "pppd-no-peerdns": "pppd-use-peerdns"}
DESKTOP = {"config", "help", "version", "pinentry", "use-syslog"}
PRIVATE = {"password", "cookie", "cookie-on-stdin", "otp", "pem-passphrase"}
MANAGED = {"insecure-ssl", "seclevel-1", "pppd-plugin", "pppd-log", "pppd-call"}
REFERENCE = set(DIRECT) | {"ifname", "saml-login"} | ALIASES.keys() | DESKTOP | PRIVATE | MANAGED


class Compatibility(unittest.TestCase):
    def test_option_boundaries(self):
        self.assertEqual(len(REFERENCE), 41)
        self.assertEqual(config.SYSTEM_ONLY, MANAGED)
        self.assertEqual(config.SECRETS, PRIVATE - {"cookie-on-stdin"})
        for key in MANAGED | PRIVATE:
            with self.subTest(option=key), self.assertRaises(ValueError):
                config.validate({**BASE, key: "1"})
        for key in ALIASES.values():
            self.assertIn(key, config.BOOLEANS)
            self.assertIn(f"{key} = 0\n", config.native_config({**BASE, key: "0"}))

    def test_full_personal_profile(self):
        client = bridge.ClientInfo("1.24.2", "", REFERENCE)
        for options in ({**DIRECT, **FILE_ONLY, "ifname": "eth0"}, SAML):
            profile = config.validate({**BASE, **options})
            self.assertFalse(client.problem(profile))
            text = config.native_config(profile)
            self.assertEqual(config.import_config(text), (profile, set()))
            self.assertEqual(dict(config.parse_lines(text)).keys(), profile.keys() - config.LOCAL)


def check_client(binary):
    info = bridge.inspect_client(binary)
    if info.version != "1.24.2" or info.flags != REFERENCE:
        raise SystemExit(f"Expected the 1.24.2 Linux reference build. Found {info.version}. "
                         f"Missing {sorted(REFERENCE - info.flags)}, extra {sorted(info.flags - REFERENCE)}.")
    for options in ({**DIRECT, **FILE_ONLY}, SAML):
        lines = config.native_config({**BASE, **options}).splitlines()
        # Deliberately stop at client-side validation, before login, DNS or PPP.
        data = "\n".join(s for s in lines if not s.startswith("host = ")) + "\n"
        if "host" in dict(config.parse_lines(data)):
            raise ValueError("Unexpected gateway in parser fixture")
        with ExitStack() as stack:
            fd = bridge.sealed(stack, data.encode())
            result = subprocess.run([binary, "-c", f"/proc/self/fd/{fd}"], env=bridge.ENV, cwd="/",
                                    pass_fds=(fd,), timeout=5, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.stdout.partition(b"Usage:")[0].strip() != b"ERROR:  Specify a valid host:port couple.":
            raise SystemExit("The native parser did not accept the hostless fixture as expected.")
    print(f"OpenFortiVPN {info.version} matched {len(info.flags)} flags and parsed both hostless fixtures.")


if __name__ == "__main__":
    check_client(str(Path(sys.argv[1]).resolve(strict=True)))
