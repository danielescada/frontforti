from contextlib import ExitStack
import json
import subprocess
import unittest
from unittest.mock import patch

from frontforti import bridge, diagnostics, storage
from frontforti.session import MESSAGES, Session, launch_command


class DiagnosticsTests(unittest.TestCase):
    def test_probe_reads_only_advertised_flags(self):
        help_text = b"Usage: --unlisted\n  -c <file>, --config=<file>\n  --saml-login[=port]\n"
        with patch("subprocess.check_output", side_effect=[b"1.24.2\n", help_text]) as probe:
            info = bridge.inspect_client("client")
        self.assertEqual([call.args[0] for call in probe.call_args_list],
                         [["client", "--version"], ["client", "--help"]])
        self.assertEqual(info.flags, {"saml-login", "config"})
        self.assertFalse(info.problem({"auth": "saml", "host": "vpn.test", "saml-login": "8020"}))
        self.assertEqual(info.problem({"auth": "cookie"}), "unsupported")
        self.assertEqual(info.missing({"use-resolvconf": "1"}), ["use-resolvconf"])

    def test_missing_unsupported_and_outdated(self):
        for version, expected in (("1.24.1-2", "outdated"), ("garbage", "unavailable"),
                                  ("1.24.2", ""), ("1.25.0", "")):
            info = bridge.ClientInfo(version, "", frozenset({"config"}))
            self.assertEqual(info.problem({}), expected)
        with patch("subprocess.check_output", side_effect=subprocess.TimeoutExpired("client", 2)):
            self.assertEqual(bridge.inspect_client("client").problem({}), "unavailable")

    def test_preflight_stops_before_polkit(self):
        with patch("os.access", return_value=True), patch.object(bridge, "trusted", return_value=True), \
                patch.object(bridge, "inspect_client", return_value=bridge.ClientInfo("1.24.2", "", {"config"})):
            self.assertEqual(launch_command({"trusted-cert": "a" * 64}), "unsupported")

    def test_local_report_has_no_profile_identifiers(self):
        info = bridge.ClientInfo("1.24.2", "", {"config", "username", "pppd-use-peerdns", "trusted-cert"})
        p = {"username": "private", "name": "hidden", "host": "internal.test", "trusted-cert": "f" * 64,
             "pppd-use-peerdns": "1"}
        report = diagnostics.report(info, p, Session())
        self.assertIn("Two services", report)
        for value in ("internal.test", "hidden", "private", "f" * 64):
            self.assertNotIn(value, report)

    def test_trace_uses_a_single_native_verbose_flag(self):
        for mode, count in (("quiet", 0), ("normal", 0), ("detailed", 1), ("trace", 1)):
            p = {"host": "vpn.test", "username": "me", "verbosity": mode}
            with ExitStack() as stack:
                args = bridge.prepare(json.loads(storage.request_bytes(p)), stack, "client")[0]
                self.assertEqual(args.count("-v"), count)
                self.assertNotIn("-vv", args)

    def test_trace_discards_dynamic_values_and_secrets(self):
        messages = (b"DEBUG:  Found dns server secret in xml config\n"
                    b"DEBUG:  Cookie: secret\nDEBUG:  resolvconf_call: secret\n"
                    b"DEBUG:  Setting new half-internet routes...\n"
                    b"INFO:   Restoring routes...\nDEBUG:  Configuration password = secret\n")
        self.assertEqual(list(bridge.Output({}).feed(messages)), [])
        parsed = list(bridge.Output({"verbosity": "trace"}).feed(messages))
        self.assertEqual(parsed, ["dns-supplied", "resolvconf", "half-routes", "restore-routes"])
        self.assertTrue(bridge.TRACE <= MESSAGES.keys())
        self.assertNotIn("secret", repr(parsed))

    def test_client_errors(self):
        parser = bridge.Output({})
        self.assertEqual(parser.line("ERROR: Gateway replied to authentication with an unsupported challenge"),
                         "challenge")
        self.assertEqual(parser.line("ERROR: Authentication failed"), "denied")
        self.assertEqual(parser.line("WARN: Ignoring option X in the configuration file."), "unsupported")
        self.assertEqual(parser.line("WARN: Ignoring pppd option X in the config file."), "unsupported")
        for item in ("pppd-use-peerdns", "use-resolvconf", "trusted-cert", "min-tls"):
            self.assertEqual(parser.line(f"WARN: Bad {item} in configuration file: invalid."), "configuration")
