"""Defensive regression tests. Only isolated local fixtures, never live credentials."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox

from frontforti import bridge, config, linux_security, storage
from frontforti.dialogs import ProfileDialog
from frontforti.session import Session, pinentry_commands
from frontforti.window import Window

APP = QApplication.instance() or QApplication([])
APP.setQuitOnLastWindowClosed(False)
BASE = {"host": "vpn.example", "username": "test"}
PEM = b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"


class SecurityTests(unittest.TestCase):
    def test_pinentry_identifier_is_escaped_and_account_only(self):
        p = {**BASE, "username": "A B%0a", "realm": "a&b", "port": "443"}
        data = pinentry_commands("password", p)
        self.assertIn(b"SETKEYINFO A%20B%250a_a%26b_vpn.example_password\n", data)
        for prompt in ("cookie", "otp", "pem", "pin"):
            self.assertNotIn(b"SETKEYINFO", pinentry_commands(prompt, p))

    def test_early_code_framing(self):
        for value in (b"X" * 64 + b"\n", b"123456\nextra\n", b"\n", b"12\x0034\n"):
            r, w = os.pipe()
            try:
                os.write(w, value)
                with self.assertRaises(ValueError):
                    bridge.read_early_code(r, bytearray(), lambda: False)
            finally:
                os.close(r)
                os.close(w)

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.settings = storage.Settings(self.root / "profiles.json", [BASE.copy()])
        self.settings.save()

    def test_stale_save_does_not_restore_removed_trust(self):
        self.settings.current["trusted-cert"] = "a" * 64
        self.settings.save()
        other = self.settings.load()
        del other.current["trusted-cert"]
        other.save()
        self.settings.theme = "OLED"
        with self.assertRaises(storage.SettingsChanged):
            self.settings.save()
        self.assertNotIn("trusted-cert", self.settings.load().current)

    def test_deletion_is_not_a_valid_snapshot(self):
        self.settings.path.unlink()
        with self.assertRaises(storage.SettingsChanged):
            self.settings.load()
        with self.assertRaises(storage.SettingsChanged):
            self.settings.save()
        self.assertFalse(self.settings.path.exists())

    def test_refuse_stale_connection_before_launch(self):
        w = Window(self.settings)
        other = self.settings.load()
        other.current["host"] = "changed.example"
        other.save()
        with patch.object(QMessageBox, "warning") as warning, patch.object(w.session, "start") as start:
            w.toggle()
            warning.assert_called_once()
            start.assert_not_called()
        w.deleteLater()

    def test_deny_shared_settings_and_hard_links(self):
        self.settings.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.settings.load()
        self.settings.path.chmod(0o600)
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            self.settings.load()
        self.root.chmod(0o700)
        os.link(self.settings.path, self.root / "copy")
        with self.assertRaises(ValueError):
            self.settings.load()

    def test_file_checks_use_the_opened_inode(self):
        file = self.root / "config"
        file.write_bytes(b"approved")
        with linux_security.regular(file) as (stream, _):
            file.rename(self.root / "old")
            file.write_bytes(b"replaced")
            self.assertEqual(stream.read(), b"approved")
        link = self.root / "alias"
        link.symlink_to(file)
        with self.assertRaises(ValueError):
            storage.read_regular(link)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            storage.read_regular(fifo)

    def test_private_key_permissions_and_types(self):
        key = self.root / "private.pem"
        key.write_bytes(b"-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----")
        key.chmod(0o640)
        with self.assertRaises(ValueError):
            storage.read_pem("user-key", key)
        key.chmod(0o600)
        self.assertTrue(storage.read_pem("user-key", key))
        with self.assertRaises(ValueError):
            storage.read_pem("ca-file", key)
        key.write_bytes(PEM)
        with self.assertRaises(ValueError):
            storage.read_pem("user-key", key)

    def test_ca_snapshot_binding_in_gui_and_helper(self):
        ca = self.root / "fixture.pem"
        ca.write_bytes(PEM)
        p = {**BASE, "ca-file": str(ca)}
        with self.assertRaises(storage.CertificateChanged):
            storage.request_bytes(p)
        p["ca-sha256"] = storage.ca_digest(ca)
        message = json.loads(storage.request_bytes(p))
        message["profile"]["ca-sha256"] = "0" * 64
        with ExitStack() as stack, self.assertRaises(ValueError):
            bridge.prepare(message, stack, "unused")
        ca.write_bytes(PEM.replace(b"fixture", b"renewed"))
        with self.assertRaises(storage.CertificateChanged):
            storage.request_bytes(p)

    def test_changing_ca_contents_requires_a_new_decision(self):
        ca = self.root / "test.pem"
        ca.write_bytes(PEM)
        p = {**BASE, "ca-file": str(ca), "ca-sha256": storage.ca_digest(ca)}
        ca.write_bytes(PEM + b"\n")
        editor = ProfileDialog(None, config.validate(p), editing=True)
        with patch.object(QMessageBox, "exec", return_value=QMessageBox.StandardButton.Cancel) as confirm:
            editor.accept()
            confirm.assert_called_once()
            self.assertFalse(editor.result())
        editor.deleteLater()

    def test_import_does_not_choose_local_credentials_or_trust(self):
        file = self.root / "vpn.conf"
        file.write_text("host = vpn.example\nusername = test\nuser-cert = /etc/identity.pem\n"
                        "user-key = /etc/identity.key\nca-file = /etc/bundle.pem\n"
                        "pinentry = pinentry-qt\n# frontforti proxy = proxy.example:80\n"
                        "trusted-cert = " + "1" * 64 + "\n")
        window = Window(self.settings)
        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(file), "")), \
                patch.object(window, "editor") as edit:
            window.import_profile()
            self.assertEqual(edit.call_args.kwargs["initial"], config.validate(BASE))
        window.deleteLater()

    def test_duplicate_options_and_ambiguous_numeric_hosts(self):
        with self.assertRaises(ValueError):
            config.parse_json(b'{"port": 443, "port": 8443}')
        with self.assertRaises(ValueError):
            config.import_config("host = one.example\nhost = two.example")
        for name in ("127.1", "0177.000.0.1", "0x7f.0.0.1", "01234567", "256.0.0.0"):
            self.assertFalse(config.valid_host(name))
        for name in ("127.0.0.1", "office-1", "vpn.example"):
            self.assertTrue(config.valid_host(name))

    def test_prompt_order_and_count(self):
        output = bridge.Output(BASE)
        self.assertFalse(output.allow_prompt("otp"))
        self.assertTrue(output.allow_prompt("password"))
        self.assertFalse(output.allow_prompt("password"))
        output.line("INFO:   Connected to gateway.")
        self.assertFalse(output.allow_prompt("password"))
        self.assertFalse(output.allow_prompt("pin"))
        self.assertFalse(output.allow_prompt("pem"))
        self.assertTrue(output.allow_prompt("otp"))
        self.assertFalse(output.allow_prompt("otp"))
        output.line("INFO:   Authenticated.")
        self.assertFalse(output.allow_prompt("otp"))
        self.assertFalse(bridge.Output({"auth": "cookie"}).allow_prompt("password"))
        self.assertTrue(bridge.Output({"user-key": "/key"}).allow_prompt("pem"))
        self.assertTrue(bridge.Output({"user-cert": "pkcs11:"}).allow_prompt("pin"))

    def test_certificate_review_requires_first_handshake(self):
        output = bridge.Output(BASE)
        output.line("INFO:   Connected to gateway.")
        self.assertEqual(output.line("ERROR:  Gateway certificate validation failed"), "untrusted")
        self.assertFalse(output.awaiting_digest)
        self.assertEqual(output.line("ERROR:      --trusted-cert " + "b" * 64), "error")

    def test_saml_is_confined_to_selected_origin_and_login_path(self):
        session = Session()
        session.request = {"auth": "system", "host": "vpn.example", "port": "443"}
        url = "https://vpn.example:443/remote/saml/start?redirect=1"
        self.assertTrue(session.allowed_browser_url(QUrl(url), url))
        for wrong in (url.replace("vpn.example", "other.example"), url.replace(":443", ":8443"),
                      url + "#section", url + "&extra=1", url.replace("https", "http"),
                      url.replace("vpn.example", "person@vpn.example")):
            self.assertFalse(session.allowed_browser_url(QUrl(wrong), wrong))
        session.request["auth"] = "password"
        self.assertFalse(session.allowed_browser_url(QUrl(url), url))

    def test_request_limits_and_version(self):
        message = json.loads(storage.request_bytes(BASE))
        for version in (None, 0, False, float(config.PROTOCOL)):
            with ExitStack() as stack, self.assertRaises(ValueError):
                bridge.prepare(dict(message, protocol=version), stack, "unused")
        r, w = os.pipe()
        try:
            os.write(w, b'{"user": "sample"}\n')
            with patch.object(config, "MAX_REQUEST", 8), self.assertRaises(ValueError):
                bridge.read_request(r)
        finally:
            os.close(r)
            os.close(w)

    def test_privileged_paths_are_restricted(self):
        for options in ({"pppd-log": "/tmp/log"}, {"pppd-call": "name/peer"},
                        {"pppd-plugin": "relative.so"}, {"user-key": "/dev/null"}):
            with self.assertRaises((OSError, ValueError)):
                bridge.check_references(options)

    def test_polkit_scope_and_no_cached_authorization(self):
        action = ET.parse(next(Path("packaging").glob("*.policy"))).find("action")
        self.assertEqual(action.findtext("defaults/allow_active"), "auth_admin")
        self.assertEqual(action.findtext("defaults/allow_inactive"), "no")
        self.assertEqual(action.findtext("defaults/allow_any"), "no")
        self.assertEqual([(a.get("key"), a.text) for a in action.findall("annotate")],
                         [("org.freedesktop.policykit.exec.path", bridge.HELPER)])

    def test_dump_protection_is_process_local(self):
        code = ("from frontforti.linux_security import protect_memory; import ctypes,resource;"
                "protect_memory(); assert ctypes.CDLL(None).prctl(3,0,0,0,0)==0;"
                "assert resource.getrlimit(resource.RLIMIT_CORE)==(0,0)")
        subprocess.run([sys.executable, "-B", "-c", code], timeout=5, check=True)
