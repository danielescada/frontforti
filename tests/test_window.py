import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QCheckBox, QLineEdit, QMessageBox, QSystemTrayIcon

from frontforti import config, storage
from frontforti.design import init_style
from frontforti.dialogs import Activity, AdministratorDraft, CertificateDialog, ExceptionsDialog, ProfileDialog
from frontforti.window import Window

APP = QApplication.instance() or QApplication([])
APP.setQuitOnLastWindowClosed(False)
init_style(APP)
FAKE = [sys.executable, "-m", "tests.worker", str(Path(__file__).with_name("client.py").resolve())]
BASE = {"host": "vpn.example", "username": "ada"}


class WindowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        launcher = patch("frontforti.session.launch_command", return_value=FAKE)
        launcher.start()
        self.addCleanup(launcher.stop)
        self.settings = storage.Settings(Path(tmp.name) / "frontforti" / "profiles.json")
        self.w = Window(self.settings, True)
        self.s = self.w.session
        self.w.show()
        APP.processEvents()

    def tearDown(self):
        if self.s.active:
            self.s.stop()
            self.wait(lambda: not self.s.active)
        self.w.hide()
        self.w.deleteLater()
        APP.processEvents()

    def wait(self, condition, timeout=4):
        end = time.monotonic() + timeout
        while not condition() and time.monotonic() < end:
            QTest.qWait(10)
        self.assertTrue(condition(), (self.s.state, self.w.events))

    def launch(self, **profile):
        p = config.validate(profile or BASE)
        self.settings.profiles = [p]
        self.settings.save()
        self.w.render()
        self.w.action.click()

    def answer(self, prompt, value):
        self.wait(lambda: self.w.secret is not None and self.s.pending == prompt)
        dialog = self.w.secret
        self.assertEqual(dialog.edit.echoMode(), QLineEdit.EchoMode.Password)
        dialog.edit.setText(value)
        QTest.keyClick(dialog.edit, Qt.Key.Key_Return)
        self.assertIsNone(self.w.secret)

    def test_editor_and_theme(self):
        def enter():
            dialog = APP.activeModalWidget()
            dialog.fields["host"].setText("vpn.test")
            dialog.fields["username"].setText("alex")
            dialog.accept()

        QTimer.singleShot(0, enter)
        self.w.action.click()
        for theme in config.THEMES:
            self.w.themes[theme].click()
            APP.processEvents()
            self.assertEqual(self.settings.load().theme, theme)
            self.assertFalse(self.w.grab().isNull())
        self.assertEqual(self.settings.load().current["host"], "vpn.test")
        self.assertEqual(self.w.palette().window().color().name(), "#000000")
        self.assertTrue(self.w.card.isVisible())

    def test_import_requires_individual_choices(self):
        p, skipped, review = config.review_import(
            "host = vpn.test\npassword = hidden\n# frontforti proxy = environment\n"
            "# frontforti ifname = eth0\ntrusted-cert = " + "a" * 64)
        self.assertEqual(skipped, {"password"})
        self.assertNotIn("hidden", repr(review))
        dialog = ProfileDialog(self.w, p, review=review)
        dialog.show()
        def select_interface():
            review = APP.activeModalWidget()
            for box in review.findChildren(QCheckBox):
                if box.text() == "Network interface":
                    box.click()
            review.accept()
        QTimer.singleShot(0, select_interface)
        dialog.review_import()
        values = dialog.collect()
        self.assertEqual(values["ifname"], "eth0")
        self.assertNotIn("proxy", values)
        self.assertNotIn("trusted-cert", values)
        dialog.reject()

    def test_auth_options(self):
        dialog = ProfileDialog(self.w, BASE)
        dialog.show()
        for auth in config.AUTH:
            box = dialog.fields["auth"]
            box.setCurrentIndex(box.findData(auth))
            dialog.fields["system"].setText("enterprise.conf")
            dialog.fields["user-cert"].setText("pkcs11:")
            p = dialog.collect()
            self.assertEqual(p["auth"], auth)
            self.assertEqual("username" in p, auth in ("password", "identity"))
            self.assertEqual("saml-login" in p, auth == "saml")
            self.assertEqual("host" in p, auth != "system")
        dialog.reject()

    def test_custom_trust_requires_confirmation(self):
        dialog = ProfileDialog(self.w, {**BASE, "trusted-cert": "ab" * 32})
        dialog.show()
        with patch.object(QMessageBox, "exec", return_value=QMessageBox.StandardButton.Cancel):
            dialog.accept()
            self.assertTrue(dialog.isVisible())
            self.assertEqual(dialog.tabs.currentIndex(), 2)
        with patch.object(QMessageBox, "exec", return_value=QMessageBox.StandardButton.Save):
            dialog.accept()
            self.assertFalse(dialog.isVisible())

    def test_activity(self):
        dialog = Activity(self.w)
        dialog.show()
        self.s.activity.emit("interface")
        self.s.activity.emit("up")
        self.assertIn("Tunnel established", dialog.view.toPlainText())
        self.assertNotIn("interface", dialog.view.toPlainText())
        dialog.level.setCurrentIndex(2)
        self.assertIn("interface", dialog.view.toPlainText())
        dialog.reject()

    def test_code_and_background_restore(self):
        self.launch(**BASE, **{"no-ftm-push": "1"})
        self.answer("password", "fixture-secret")
        self.answer("otp", "420000")
        self.wait(lambda: self.s.connected)
        self.assertEqual(self.w.headline.text(), "Connected")
        self.assertFalse(self.w.edit.isEnabled())
        self.w.close()
        self.assertTrue(self.w.isHidden())
        self.assertTrue(self.s.connected)
        self.w.restore()
        self.assertTrue(self.w.isVisible())
        self.w.tray_toggle.trigger()
        self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.state, "idle")
        self.assertEqual(self.s.proc.exitCode(), 0)
        for secret in ("fixture-secret", "fixture-cookie", "420000"):
            self.assertNotIn(secret, repr(self.w.events) + self.settings.path.read_text())
        self.assertEqual(self.w.tray_toggle.text(), "Connect")

    def test_code_before_password(self):
        settings = {**BASE, "otp-before": "1", "no-ftm-push": "1"}
        dialog = ProfileDialog(self.w, settings)
        dialog.show()
        self.assertEqual(dialog.collect()["otp-before"], "1")
        dialog.reject()
        self.launch(**settings)
        self.answer("otp", "420000")
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.s.connected)
        self.assertEqual([key for key, _ in self.w.events].count("otp"), 1)
        self.assertNotIn("420000", repr(self.w.events) + self.settings.path.read_text())

    def test_cancel_early_code(self):
        self.launch(**BASE, **{"otp-before": "1", "no-ftm-push": "1"})
        self.wait(lambda: self.s.pending == "otp")
        self.w.secret.reject()
        self.wait(lambda: not self.s.active)
        self.assertNotIn("password", [key for key, _ in self.w.events])

    def test_cookie(self):
        self.launch(host="vpn.example", auth="cookie")
        self.answer("cookie", "fixture-cookie")
        self.wait(lambda: self.s.connected)

    def test_username_prompt_is_ephemeral(self):
        with patch("frontforti.window.QInputDialog.getText", return_value=("one-use-account", True)):
            self.launch(host="vpn.example")
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.s.connected)
        self.assertNotIn("username", self.settings.load().current)
        self.assertNotIn("one-use-account", repr(self.w.events))

    def test_browser_origin(self):
        with patch("frontforti.window.QDesktopServices.openUrl", return_value=True) as opener:
            self.launch(host="vpn.example", realm="work/x", auth="saml")
            self.wait(lambda: self.s.connected)
            opener.assert_called_once()
            self.assertEqual(opener.call_args.args[0].toEncoded().data().decode(),
                             "https://vpn.example:443/remote/saml/start?redirect=1&realm=work%2Fx")

    def test_cancel_during_prompt(self):
        self.launch()
        self.wait(lambda: self.w.secret is not None)
        self.w.secret.reject()
        self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.state, "idle")

    def test_profile_removed_during_authorization(self):
        self.launch()
        self.settings.path.unlink()
        with patch("frontforti.storage.request_bytes") as request:
            self.wait(lambda: not self.s.active)
            request.assert_not_called()
        self.assertEqual(self.s.state, "profile-changed")
        self.assertIsNone(self.w.secret)

    def test_rejected_client_setting_stops_before_password(self):
        self.launch(host="invalid-config.example", username="test")
        self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.state, "configuration")
        self.assertNotIn("password", [key for key, _ in self.w.events])

    def test_trust_revoked_during_password_prompt(self):
        self.launch(**BASE, **{"trusted-cert": "a" * 64})
        self.wait(lambda: self.s.pending == "password")
        fresh = self.settings.load()
        del fresh.current["trusted-cert"]
        fresh.save()
        with patch.object(self.s.proc, "write") as send:
            self.answer("password", "fixture-secret")
            send.assert_not_called()
        self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.state, "profile-changed")
        self.assertNotIn("trusted-cert", self.settings.load().current)

    def test_temporary_profile_uses_reviewed_snapshot(self):
        self.w.connect_profile(config.validate(BASE), once=True)
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.s.connected)
        self.assertFalse(self.settings.path.exists())

    def test_close_control_pipe_on_crash(self):
        self.launch()
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.s.connected)
        # Simulate the GUI losing its end of the control pipe.
        self.s.proc.closeWriteChannel()
        self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.state, "lost")
        self.assertEqual(self.s.proc.exitCode(), 0)

    def test_unexpected_disconnect_before_up(self):
        self.launch(host="drop.example", username="ada")
        self.answer("password", "fixture-secret")
        self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.state, "failed")
        self.assertFalse(self.s.connected)

    def test_polkit_cancellation(self):
        with patch("frontforti.session.launch_command", return_value=[sys.executable, "-c", "exit(126)"]):
            self.launch()
            self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.state, "cancelled")

    def test_tray_quit_during_tunnel(self):
        self.launch()
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.s.connected)
        with patch("frontforti.window.QApplication.quit") as quit_app:
            self.w.tray_quit.trigger()
            self.wait(lambda: not self.s.active)
            quit_app.assert_called_once()
        self.assertEqual(self.s.proc.exitCode(), 0)

    def test_route_warning(self):
        self.launch(host="routes.example", username="sam")
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.s.connected)
        self.assertIn("routes", self.w.detail.text())
        self.assertEqual(self.w.tray_status.text(), "Check VPN settings")
        self.assertEqual(self.w.headline.text(), "Check VPN settings")

    def test_shutdown_drains_logs_and_reports_cleanup_warning(self):
        self.launch(host="cleanup.example", username="sam")
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.s.connected)
        self.s.stop()
        self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.proc.exitCode(), 0)
        self.assertEqual(self.s.state, "cleanup")
        self.assertIn("routes", self.w.detail.text())

    def test_legacy_helper_rejected_before_profile_or_credentials(self):
        old = [sys.executable, "-c", "import sys; print('ready', flush=True); assert not sys.stdin.read()"]
        with patch("frontforti.session.launch_command", return_value=old):
            self.launch()
            self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.proc.exitCode(), 0)
        self.assertEqual(self.s.state, "mismatch")
        self.assertIsNone(self.w.secret)

    def test_certificate_failure(self):
        self.launch(host="reject.example", username="test")
        self.answer("password", "fixture-secret")
        self.wait(lambda: not self.s.active)
        self.assertEqual(self.s.state, "untrusted")
        self.assertFalse(self.s.connected)
        self.assertNotIn("f" * 64, repr(self.w.events))
        self.assertIsNotNone(self.w.review)
        self.assertFalse(self.w.review.trust.isEnabled())
        self.assertEqual(self.w.review.certificate.digest, "f" * 64)
        self.w.review.accept()
        self.assertTrue(self.w.review.isVisible())
        self.w.review.reject()
        self.assertNotIn("trusted-cert", self.settings.load().current)
        self.assertTrue(self.w.review_link.isVisible())
        self.w.review_link.click()
        self.assertFalse(self.w.review.verified.isChecked())
        self.w.review.reject()

    def test_review_scope_preserves_exceptions_and_requires_new_connection(self):
        profile = config.validate({"host": "reject.example", "username": "ada",
                                   "port": "8443", "trusted-cert": "a" * 64})
        self.settings.profiles = [{**profile, "name": "Other"}, profile]
        self.settings.selected = 1
        self.settings.save()
        self.w.render()
        self.w.toggle()
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.w.review is not None)
        review = self.w.review
        self.assertEqual(review.certificate.port, "8443")
        self.assertFalse(self.w.tray_toggle.isEnabled())
        review.copy.click()
        self.assertEqual(APP.clipboard().text(), "f" * 64)
        review.verified.click()
        review.trust.click()
        self.assertEqual(self.s.state, "trust-saved")
        self.assertFalse(self.s.active)
        saved = self.settings.load()
        self.assertEqual(saved.profiles[0]["trusted-cert"], "a" * 64)
        self.assertEqual(saved.current["trusted-cert"], "a" * 64 + "," + "f" * 64)
        self.w.action.click()
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.s.connected)

    def test_stale_review_never_updates_disk(self):
        self.launch(host="reject.example", username="ada")
        self.answer("password", "fixture-secret")
        self.wait(lambda: self.w.review is not None)
        fresh = self.settings.load()
        fresh.current["host"] = "changed.example"
        fresh.save()
        with patch.object(QMessageBox, "warning") as warning:
            self.w.review.verified.click()
            self.w.review.trust.click()
            warning.assert_called_once()
        self.assertEqual(self.settings.load(), fresh)

    def test_independent_fingerprint_comparison(self):
        cert = config.Certificate("vpn.example", "443", "a1" * 32)
        for theme in config.THEMES:
            self.w.change_theme(theme)
            dialog = CertificateDialog(self.w, config.validate(BASE), cert)
            dialog.show()
            dialog.verified.click()
            self.assertTrue(dialog.trust.isEnabled())
            for value in ("a1" * 31, "a1" * 31 + "A2", "XX", "A1" * 32 + ","):
                dialog.reference.setText(value)
                self.assertFalse(dialog.trust.isEnabled())
                self.assertFalse(dialog.verified.isEnabled())
            dialog.reference.setText(":".join(["A1"] * 32))
            self.assertTrue(dialog.verified.isEnabled())
            self.assertFalse(dialog.trust.isEnabled())
            APP.processEvents()
            self.assertGreaterEqual(dialog.digest.height(), dialog.digest.sizeHint().height())
            dialog.verified.click()
            self.assertTrue(dialog.trust.isEnabled())
            dialog.reject()

    def test_malformed_fingerprint_cannot_be_saved(self):
        self.launch(host="malformed.example", username="ada")
        self.answer("password", "fixture-secret")
        self.wait(lambda: not self.s.active)
        self.assertIsNone(self.w.review)
        self.assertIsNone(self.s.certificate)
        self.assertFalse(self.w.review_link.isVisible())

    def test_review_managed_configuration_is_read_only(self):
        d = CertificateDialog(self.w, {"auth": "system", "system": "office"},
                              config.Certificate("vpn.example", "443", "b" * 64))
        d.show()
        self.assertFalse(d.trust.isVisible())
        self.assertFalse(d.verified.isVisible())
        d.reject()

    def test_administrator_preview(self):
        d = AdministratorDraft(self.w, config.validate(BASE))
        d.peer.setText("office")
        self.assertIn("pppd-call = office", d.data)
        self.assertTrue(d.export.isEnabled())
        d.log.setText("/tmp/invalid")
        self.assertEqual(d.data, "")
        self.assertFalse(d.export.isEnabled())
        d.reject()

    def test_managed_legacy_approval(self):
        worker = [sys.executable, "-c", f"print('ready {config.PROTOCOL}',flush=True); input(); "
                  "print('managed vpn.test 443 legacy hooks',flush=True); "
                  "assert input() == 'continue'; print('password',flush=True); input()"]
        with patch("frontforti.session.launch_command", return_value=worker), \
                patch.object(QMessageBox, "exec", return_value=QMessageBox.StandardButton.Yes) as confirm:
            self.launch(auth="system", system="company")
            self.wait(lambda: self.w.secret is not None)
            confirm.assert_called_once()
            self.assertEqual(self.s.request["host"], "vpn.test")
            self.assertNotIn("host", self.s.profile)
            self.w.secret.reject()

    def test_revoke_before_endpoint_change(self):
        profile = {**BASE, "trusted-cert": "0" * 64 + "," + "1" * 64}
        dialog = ProfileDialog(self.w, config.validate(profile), editing=True)
        dialog.show()
        dialog.fields["host"].setText("new.example")
        dialog.accept()
        self.assertTrue(dialog.error.isVisible())
        def clear():
            editor = APP.activeModalWidget()
            if isinstance(editor, ExceptionsDialog):
                for btn in editor.findChildren(type(self.w.action)):
                    if btn.text() == "Remove":
                        btn.click()
            editor.accept()
        QTimer.singleShot(0, clear)
        dialog.manage_exceptions()
        dialog.accept()
        self.assertNotIn("trusted-cert", dialog.profile)
        self.assertFalse(dialog.isVisible())

    def test_no_tray_or_bus(self):
        with patch.object(QSystemTrayIcon, "isSystemTrayAvailable", return_value=False):
            self.w.can_relaunch = False
            self.w.close()
            self.assertTrue(self.w.isMinimized())
            self.w.restore()
            self.assertFalse(self.w.isMinimized())

    def test_no_polkit_or_client(self):
        for result in ("helper", "startfailed", "missing"):
            with patch("frontforti.session.launch_command", return_value=result):
                self.launch()
                self.assertEqual(self.s.state, result)
                self.assertFalse(self.s.active)
