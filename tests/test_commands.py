"""Exercise the command boundary without connecting to the desktop bus."""
from contextlib import redirect_stderr
from io import StringIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication
from frontforti import commands, storage
from frontforti.window import Window

APP = QApplication.instance() or QApplication([])
APP.setQuitOnLastWindowClosed(False)


class Commands(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.settings = storage.Settings(self.root / "profiles.json", [
            {"name": name, "host": "demo.invalid", "username": "test"}
            for name in ("One", "Two", "Two", "Work VPN")])
        self.settings.save()
        self.w = Window(self.settings)
        self.addCleanup(self.w.deleteLater)
        self.control = commands.Activation(self.w)

    def test_parse(self):
        self.assertEqual(commands.parse(["--connect", "Work VPN"]), ("connect", "Work VPN"))
        self.assertEqual(commands.parse(["--minimized", "--connect", "One"]), ("background", "One"))
        self.assertEqual(commands.parse(["--config", "file"]), ("config", str(Path.cwd() / "file")))
        for args in [["--password", "secret"], ["--cookie=secret"], ["--conn", "x"],
                     ["--status", "--disconnect"], ["--minimized", "--config", "file"]]:
            output = StringIO()
            with redirect_stderr(output), self.assertRaises(SystemExit):
                commands.parse(args)
            self.assertNotIn("secret", output.getvalue())

    def test_command_allowlist(self):
        for action, value, reply in (("shell", "", "invalid"), ("config", "relative", "invalid"),
                                     ("connect", "Two", "ambiguous"), ("connect", "None", "missing")):
            self.assertEqual(self.control.Command(action, value), reply)
        self.assertEqual(self.control.Command("status", ""), "disconnected")

    def test_queue_exact_profile_only_once(self):
        with patch.object(self.w.session, "start") as start:
            self.assertEqual(self.control.Command("background", "Work VPN"), "ok")
            self.assertEqual(self.control.Command("connect", "One"), "busy")
            APP.processEvents()
            start.assert_called_once_with(self.w.settings.current, None)
            self.assertEqual(self.w.settings.current["name"], "Work VPN")

    def test_read_external_file_once_without_persistence(self):
        source = self.root / "vpn.conf"
        source.write_text("host = first.invalid\nusername = test\npassword = omitted\n")
        with patch.object(self.w.session, "start") as start:
            self.assertEqual(self.control.Command("config", str(source)), "ok")
            source.write_text("host = changed.invalid\n")
            QTimer.singleShot(5, lambda: APP.activeModalWidget().accept())
            APP.processEvents()
            start.assert_called_once()
            profile = start.call_args[0][0]
            self.assertEqual(profile["host"], "first.invalid")
            self.assertNotIn("password", profile)
            self.assertEqual(self.settings.load(), self.settings)
            self.assertIsNone(self.w.attempt_index)
            self.w.on_state("denied")
            self.assertIsNone(self.w.temporary)
            self.assertIn("One-time", self.w.detail.text())

    def test_unsafe_files(self):
        shared = self.root / "shared.conf"
        shared.write_text("host = vpn.test\n")
        shared.chmod(0o666)
        self.assertEqual(self.control.Command("config", str(shared)), "invalid")
        for path in (self.root / "pipe", self.root / "symlink", self.root / "missing"):
            if path.name == "pipe":
                os.mkfifo(path)
            if path.name == "symlink":
                path.symlink_to(self.settings.path)
            self.assertEqual(self.control.Command("config", str(path)), "invalid")

    def test_safe_status_and_disconnect(self):
        s = self.w.session
        s.active, s.stopping = True, False
        self.assertEqual(self.control.Command("status", ""), "connecting")
        s.connected = True
        self.assertEqual(self.control.Command("status", ""), "connected")
        s.issue = "private"
        self.assertEqual(self.control.Command("status", ""), "warning")
        with patch.object(s, "stop") as stop:
            self.assertEqual(self.control.Command("disconnect", ""), "ok")
            stop.assert_called_once()
        s.active = False
