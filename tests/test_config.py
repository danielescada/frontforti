from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from frontforti import bridge, config, storage


PROFILE = {"host": "vpn.example", "username": "team\\user", "realm": "R&D"}
DIGEST = "ab" * 32


class ConfigTests(unittest.TestCase):
    def test_pkcs11_selectors(self):
        for uri in ("pkcs11:", "pkcs11:library-description=OpenSC;library-version=1.2;slot-id=2",
                    "pkcs11:slot-manufacturer=Demo;slot-description=Smart%20Card;id=%00%ff;type=cert",
                    "pkcs11:library-manufacturer=Example,Inc.;object=VPN"):
            self.assertEqual(config.validate({**PROFILE, "user-cert": uri})["user-cert"], uri)
        for item in ("slot-id=-1", "library-version=1.256", "token=x;token=y", "pin-source=file",
                     "id=%xx", "object=X?module-path=evil", "token=foo%00", "module-name=example",
                     "object=x%3bpin-value%3d1", "type=unsupported", "token=x%0a"):
            with self.subTest(item=item), self.assertRaises(ValueError):
                config.validate({**PROFILE, "user-cert": "pkcs11:" + item})

    def test_early_code_is_a_preference_only(self):
        p = config.validate({**PROFILE, "otp-before": "1", "no-ftm-push": "1"})
        self.assertNotIn("otp-before", config.native_config(p, runtime=True))
        self.assertEqual(config.import_config(config.native_config(p))[0], p)
        with self.assertRaises(ValueError):
            config.validate({**PROFILE, "otp-before": "1"})
        with self.assertRaises(ValueError):
            config.validate({**p, "otp-before": "420000"})

    def test_exported_cookie_uses_cli_not_ignored_directive(self):
        p = config.validate({"name": "Guest VPN", "auth": "cookie", "host": "vpn.test"})
        data = config.native_config(p)
        self.assertIn("--cookie-on-stdin", data)
        self.assertNotIn("cookie-on-stdin", dict(config.parse_lines(data)))
        self.assertEqual((p, set()), config.import_config(data))
        with ExitStack() as stack:
            args, _, _, _ = bridge.prepare(json.loads(storage.request_bytes(p)), stack, "client")
            self.assertIn("--cookie-on-stdin", args)
            self.assertNotIn("# frontforti", Path(args[-1]).read_text())

    def test_prompted_user_and_certificate_round_trip(self):
        for method in ("password", "identity", "cert", "saml"):
            p = config.validate({"host": "vpn.test", "auth": method, "name": "São Paulo",
                                 "user-cert": "pkcs11:token=demo", "use-syslog": "1"})
            data = config.native_config(p)
            self.assertEqual(config.import_config("\ufeff" + data)[0], p)
            self.assertNotIn("use-syslog", dict(config.parse_lines(data)))

    def test_import_rejects_conflicting_metadata(self):
        for extra in ("# frontforti auth = system", "# frontforti auth = cookie\nsaml-login = 8020",
                      "cookie-on-stdin = 1\nsaml-login = 8020", "username = example\0test",
                      "# frontforti use-syslog = 1\nuse-syslog = 0"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                config.import_config("host = vpn.test\n" + extra)

    def test_admin_export_never_becomes_a_personal_profile(self):
        p = config.validate(PROFILE)
        draft = config.administrator_draft(p, "office", "/usr/lib/pppd/2.5.5/policy.so", "test")
        self.assertIn("pppd-call = office", draft)
        self.assertIn("pppd-log = /var/log/frontforti-test.log", draft)
        self.assertIn("pppd-plugin = /usr/lib/pppd/2.5.5/policy.so", draft)
        self.assertEqual(p, config.validate(PROFILE))
        with self.assertRaises(ValueError):
            config.import_config(draft)
        for fields in ({"peer": "../office"}, {"log": "/etc/important"},
                       {"plugin": "/tmp/unsafe.so"}, {"peer": "abc\npppd-plugin = injected"}):
            with self.assertRaises(ValueError):
                config.administrator_draft(p, **fields)

    def test_managed_warnings_have_no_secrets(self):
        self.assertEqual(bridge.managed_warnings({"host": "vpn.test", "insecure-ssl": "0"}), [])
        self.assertEqual(bridge.managed_warnings({"seclevel-1": "1", "pppd-plugin": "/lib/plugin",
                                                "user-key": "private", "password": "private",
                                                "trusted-cert": DIGEST, "pppd-log": "/var/log/vpn.log"}),
                         ["legacy", "trust", "hooks", "logging", "credentials"])
        self.assertIn("legacy", bridge.managed_warnings({"min-tls": "1.0"}))

    def test_account_and_local_options_round_trip(self):
        for auth in ("identity", "password"):
            p = config.validate({**PROFILE, "auth": auth, "ifname": "eth0", "proxy": "environment",
                                 "pinentry": "pinentry-qt", "verbosity": "detailed"})
            exported = config.native_config(p)
            self.assertEqual(config.import_config(exported)[0], p)
            self.assertNotIn("# frontforti", config.native_config(p, runtime=True))
        self.assertEqual(config.import_config("host = vpn.test\ncookie-on-stdin = 0\n")[0]["auth"], "password")
        self.assertEqual(config.import_config("host = vpn.test\npinentry = /usr/bin/pinentry-qt\n")[0]["pinentry"],
                         "pinentry-qt")

    def test_environment_proxy_is_opt_in(self):
        env = {"HTTPS_PROXY": "http://proxy.test:8080/", "ALL_PROXY": "proxy2.test:8080"}
        self.assertNotIn("proxy", config.resolve_proxy(PROFILE, env))
        p = {**PROFILE, "proxy": "environment"}
        self.assertEqual(config.resolve_proxy(p, env)["proxy"], "http://proxy.test:8080")
        for val in ("", "socks5://example:1080", "http://user:pass@proxy:444", "bad:0", "environment"):
            with self.assertRaises(ValueError):
                config.resolve_proxy(p, {"https_proxy": val})
        self.assertEqual(p["proxy"], "environment")

    def test_fingerprint_normalization(self):
        self.assertEqual(config.normalize_digests(":".join(["AB"] * 32) + "," + DIGEST), DIGEST)
        for value in ("01::02", "f" * 63, DIGEST + ":00", "0x" + DIGEST, "ab:" * 32):
            with self.assertRaises(ValueError):
                config.normalize_digests(value)

    def test_round_trip(self):
        p = config.validate({**PROFILE, "port": "08443", "no-ftm-push": "1", "otp-delay": "5",
                             "set-routes": "1", "set-dns": "0", "pppd-accept-remote": "0",
                             "trusted-cert": DIGEST + ", " + "c" * 64, "pppd-ipparam": "device=ppp0",
                             "cipher-list": "HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4"})
        native = config.native_config(p)
        self.assertIn("port = 8443", native)
        self.assertEqual(native.count("trusted-cert"), 2)
        self.assertEqual(config.import_config(native), (p, set()))

    def test_import_strips_secrets(self):
        p, skipped = config.import_config("host = vpn.example\nusername = me\npassword = private\n"
                                          "otp = 123456\npem-passphrase = sensitive\npinentry = custom\n")
        self.assertEqual(skipped, {"password", "otp", "pem-passphrase", "pinentry"})
        self.assertEqual(p, {"host": "vpn.example", "username": "me", "port": "443", "auth": "password"})
        p, _ = config.import_config("host = vpn.example\ncookie = temporary\n")
        self.assertEqual(p["auth"], "cookie")
        self.assertNotIn("temporary", config.native_config(p))

    def test_invalid_or_privileged(self):
        for key, value in (
            ("host", "https://fake"), ("host", "bad\r\npppd-plugin = /tmp/x"),
            ("username", "u\npassword = hidden"), ("name", "Office\u202e"), ("name", "\ud800"),
            ("username", "á" * 33), ("pppd-ifname", "foo;id"), ("ifname", "-r"),
            ("port", "65536"), ("port", "-443"), ("otp-delay", "-1"), ("set-dns", "2"),
            ("pinentry", "/bin/true"), ("pppd-call", "office"), ("pppd-plugin", "/lib/custom.so"),
            ("pppd-log", "/tmp/log"), ("min-tls", "1.1"), ("trusted-cert", "ab"),
            ("cipher-list", "ALL:@SECLEVEL=0"), ("cipher-list", "eNULL"),
            ("user-cert", "pkcs11:token=a?module-path=/tmp/foo"), ("user-cert", "pkcs11:pin-value=1"),
            ("user-key", "relative"), ("otp", "100000"), ("cookie", "token"),
            ("proxy", "http://a:b@host:80"), ("sni", "vpn/other"), ("hostcheck", 0),
        ):
            with self.subTest(key=key, value=repr(value)), self.assertRaises(ValueError):
                config.validate({**PROFILE, key: value})

    def test_auth_variants(self):
        p = config.validate({"auth": "saml", "host": "login.example", "realm": "domain/a b"})
        self.assertEqual(p["saml-login"], "8020")
        self.assertEqual(config.saml_url(p),
                         "https://login.example:443/remote/saml/start?redirect=1&realm=domain%2Fa%20b")
        p = config.validate({"auth": "cert", "host": "vpn", "user-cert": "pkcs11:token=work;id=%AA"})
        self.assertNotIn("username", config.native_config(p))
        self.assertEqual(config.validate({"auth": "system", "system": "office.conf"})["system"], "office.conf")
        for invalid in ({"system": "../file"}, {"system": "config", "host": "override"},
                        {"system": "config", "proxy": "vpn:8080"}):
            with self.assertRaises(ValueError):
                config.validate({"auth": "system", **invalid})

    def test_storage(self):
        with tempfile.TemporaryDirectory() as root:
            settings = storage.Settings(Path(root) / "private" / "prefs.json", [PROFILE], theme="OLED")
            settings.save()
            self.assertEqual(settings.path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(settings.path.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(storage.Settings(settings.path).load(), settings)
            settings.profiles.append({**PROFILE, "password": "not-saved"})
            with self.assertRaises(ValueError):
                settings.save()
            self.assertNotIn("not-saved", settings.path.read_text())
            settings.path.write_text("invalid json")
            with self.assertRaises(ValueError):
                settings.load()

    def test_settings_reject_writable_or_linked_profiles(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "profiles.json"
            storage.Settings(file, [PROFILE]).save()
            file.chmod(0o666)
            with self.assertRaises(ValueError):
                storage.Settings(file).load()
            alias = Path(root) / "linked.json"
            alias.symlink_to(file)
            with self.assertRaises(ValueError):
                storage.Settings(alias).load()

    def test_memfd_and_environment(self):
        with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
            cert = Path(root) / "cert.pem"
            cert.write_bytes(b"-----BEGIN CERTIFICATE-----\nfixture\n")
            p = {**PROFILE, "ca-sha256": storage.ca_digest(cert), "ca-file": str(cert), "ifname": "wlan0", "proxy": "proxy.example:80",
                 "pinentry": "pinentry-qt", "no-ftm-push": "1", "use-syslog": "1"}
            req = json.loads(storage.request_bytes(p))
            args, env, fds, _ = bridge.prepare(req, stack, "/usr/bin/openfortivpn")
            self.assertEqual(env, {**bridge.ENV, "https_proxy": "http://proxy.example:80"})
            self.assertEqual(args[:3], ["/usr/bin/openfortivpn", "--ifname=wlan0", "-c"])
            native = Path(args[-1]).read_text()
            self.assertIn("no-ftm-push = 1", native)
            self.assertNotIn("pinentry", native)
            self.assertNotIn("use-syslog", native)
            self.assertNotIn(str(cert), native)
            self.assertEqual(Path(f"/proc/self/fd/{fds[0]}").read_bytes(), cert.read_bytes())
            for fd in fds:
                self.assertEqual(os.fstat(fd).st_mode & 0o777, 0o600)
                with self.assertRaises(OSError):
                    os.write(fd, b"changed")

    def test_never_open_user_paths_as_root(self):
        with ExitStack() as stack:
            for files in ({}, {"fake": "text"}, {"ca-file": "!invalid"}):
                with self.assertRaises((KeyError, ValueError)):
                    bridge.prepare({"protocol": config.PROTOCOL, "profile": {**PROFILE, "ca-file": "/etc/private"}, "files": files},
                                   stack, "ignored")
            with self.assertRaises(ValueError):
                bridge.prepare({"profile": PROFILE, "files": {}, "args": ["--help"]}, stack, "ignored")

    def test_system_options(self):
        with tempfile.TemporaryDirectory() as root, patch.object(bridge, "SYSTEM_DIR", root):
            path = Path(root) / "office"
            path.write_text("host = admin.example\nusername = me\npppd-call = enterprise\n"
                            "pinentry = custom\nuse-syslog = 1\ninsecure-ssl = 0\n")
            path.chmod(0o666)
            self.assertFalse(bridge.trusted(path))
            with self.assertRaises(ValueError):
                bridge.managed("office")
            path.chmod(0o644)
            with patch("frontforti.linux_security.os.fstat", wraps=os.fstat) as fstat, \
                    patch.object(bridge, "system_reference"):
                original = fstat._mock_wraps
                def system_owner(fd):
                    info = list(original(fd))
                    info[4] = 0
                    return os.stat_result(info)
                fstat.side_effect = system_owner
                data, options = bridge.managed("office")
                self.assertIn(b"pppd-call = enterprise", data)
                self.assertNotIn(b"pinentry", data)
                self.assertNotIn(b"use-syslog", data)
                self.assertEqual(options["use-syslog"], "1")
                path.write_text(path.read_text() + "password = hidden\n")
                with self.assertRaises(ValueError):
                    bridge.managed("office")


class EventTests(unittest.TestCase):
    def test_fingerprint_is_bound_to_failure_and_endpoint(self):
        parser = bridge.Output({"host": "vpn.example", "port": "8443"})
        line = ("ERROR:      --trusted-cert " + DIGEST.upper() + "\n").encode()
        self.assertEqual(list(parser.feed(line)), ["error"])
        alert = b"ERROR:  Gateway certificate validation failed, and the certificate digest is not in the local whitelist.\n"
        events = [event for byte in alert + line for event in parser.feed(bytes([byte]))]
        self.assertEqual(events, ["untrusted", f"fingerprint vpn.example 8443 {DIGEST}"])
        for wrong in ("unrelated.example 8443 " + DIGEST, "vpn.example 443 " + DIGEST,
                      "vpn.example 8443 " + DIGEST + "x", "vpn.example 8443 " + DIGEST + " extra"):
            self.assertIsNone(config.Certificate.parse(wrong, {**PROFILE, "auth": "password", "port": "8443"}))
        self.assertEqual(list(parser.feed(alert + b"ERROR:   issuer:\n" + line)),
                         ["untrusted", "no-fingerprint", "error"])

    def test_sensitive_debug_lines_never_leave_helper(self):
        data = (b"DEBUG:  Cookie: SVPNCOOKIE=private\nDEBUG:  Using SAML authentication URL /?id=private\n"
                b"DEBUG:  Configuration password = private\nDEBUG:  One-time password = 420000\n")
        parser = bridge.Output({})
        self.assertEqual(list(parser.feed(data)), [])
        self.assertEqual(list(parser.feed(b"ERROR:  SSL_connect: error\n")), ["tls"])

    def test_prompt_fragments(self):
        parser = bridge.Output({"otp-prompt": "Type code"})
        for fragment, event in ((b"VPN account password: ", "password"),
                                (b"Two-factor authentication token: ", "otp"),
                                (b"Please enter one-time password: ", "otp"),
                                (b"Type code now", "otp"), (b"Enter PEM pass phrase: ", "pem"),
                                (b"Enter PIN: ", "pin")):
            codes = [c for byte in fragment + b"\n" for c in parser.feed(bytes([byte]))]
            self.assertEqual(codes, [event])

    def test_no_raw_events_or_early_success(self):
        parser = bridge.Output({})
        events = list(parser.feed(b"INFO:   Connected to gateway.\nERROR:  secretstuff\n"
                                  b"INFO:   Tunnel is up and running.\nINFO:   Authenticated.\n"
                                  b"INFO:   Remote gateway has allocated a VPN.\n"
                                  b"INFO:   Interface ppp0 is UP.\nINFO:   Tunnel is up and running.\n"
                                  b"INFO:   Setting ppp0 interface down.\n"))
        self.assertEqual(events, ["gateway", "error", "authenticated", "allocated", "interface", "up", "down"])

    def test_saml(self):
        parser = bridge.Output({"host": "vpn.example", "port": "443", "saml-login": "8020"})
        events = list(parser.feed(b"INFO:   Listening for SAML login on port 8020\n"
                                  b"INFO:   Authenticate at 'https://other.invalid/'\n"))
        self.assertEqual(events, ["browser https://vpn.example:443/remote/saml/start?redirect=1"])
