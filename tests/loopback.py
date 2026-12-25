"""Optional real-client tests. Run only in a disposable user + network namespace.

Only loopback is available. The test endpoint ends authentication before
VPN allocation or PPP, and never writes requests or credentials to logs.
"""
import hashlib
import http.server
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from unittest.mock import patch
import time

from frontforti.config import PROTOCOL, Certificate, validate
from frontforti.storage import ca_digest, request_bytes


class Gateway(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def respond(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        fields = urllib.parse.parse_qs(raw.decode())
        if self.path == "/remote/logincheck" and fields.get("username") == ["test-user"]:
            if "just_logged_in" in fields and "credential" not in fields:
                self.server.result = "identity"
            if "credential" in fields:
                self.respond(b"tokeninfo=ftm_push&magic=fixture&reqid=test")
                return
            if fields.get("ftmpush") == ["1"]:
                self.server.result = "push"
            elif fields.get("code") == ["420000"]:
                self.server.result = "otp"
        self.respond(b"denied")

    def do_GET(self):
        self.respond(b"done")


class Client(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0 or socket.if_nameindex() != [(1, "lo")]:
            raise RuntimeError("Use an isolated user and network namespace with loopback only")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.ca = cls.tmp.name + "/cert.pem"
        key = cls.tmp.name + "/key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-days", "1", "-keyout", key, "-out", cls.ca], check=True,
                       stderr=subprocess.DEVNULL)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.ca, key)
        cls.digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(cls.ca).read_text())).hexdigest()
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    def attempt(self, **opts):
        self.server.result = None
        profile = {"host": "localhost", "username": "test-user", "port": str(self.server.server_port),
                   "set-dns": "0", "set-routes": "0", **opts}
        if profile.get("auth") in ("saml", "cookie"):
            del profile["username"]
        if "ca-file" in profile:
            profile["ca-sha256"] = ca_digest(profile["ca-file"])
        events = []
        with subprocess.Popen([sys.executable, "-m", "tests.worker", binary],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as worker:
            try:
                for _ in range(50):
                    self.assertTrue(select.select([worker.stdout], [], [], 4)[0], events)
                    line = worker.stdout.readline()
                    if not line:
                        break
                    event = line.decode().strip()
                    events.append(event)
                    if event == f"ready {PROTOCOL}":
                        worker.stdin.write(request_bytes(profile))
                    if event == "password":
                        worker.stdin.write(b"fixture-secret\n")
                    if event == "otp":
                        worker.stdin.write(b"420000\n")
                    if event == "cookie":
                        worker.stdin.write(b"fixture-cookie\n")
                    if event.startswith("browser "):
                        break
            finally:
                worker.stdin.close()
                worker.wait(timeout=18)
        self.assertNotIn("up", events)
        return events

    def test_push(self):
        events = self.attempt(**{"ca-file": self.ca})
        self.assertEqual(self.server.result, "push", events)
        self.assertNotIn("otp", events)
        self.assertIn("denied", events)

    def test_otp(self):
        events = self.attempt(**{"ca-file": self.ca, "no-ftm-push": "1"})
        self.assertEqual(self.server.result, "otp", events)
        self.assertIn("otp", events)

    def test_early_code(self):
        events = self.attempt(**{"ca-file": self.ca, "no-ftm-push": "1", "otp-before": "1"})
        self.assertEqual(self.server.result, "otp", events)
        self.assertEqual(events.count("otp"), 1)
        self.assertLess(events.index("otp"), events.index("password"))
        self.assertNotIn("420000", repr(events))

    def test_identity(self):
        events = self.attempt(**{"auth": "identity", "ca-file": self.ca})
        self.assertNotIn("password", events)
        self.assertEqual(self.server.result, "identity", events)

    def test_filtered_diagnostics(self):
        for trust, expected in [({"ca-file": self.ca}, "verified"),
                                ({"trusted-cert": self.digest}, "exception-used")]:
            events = self.attempt(verbosity="detailed", **trust)
            self.assertIn(expected, events)
            self.assertIn("resolving", events)
            self.assertIn("handshake", events)
            self.assertNotIn("fixture-secret", repr(events))
            self.assertNotIn("test-user", repr(events))
            self.assertNotIn(self.digest, repr(events))

    def test_untrusted(self):
        events = self.attempt()
        self.assertIsNone(self.server.result)
        self.assertIn("untrusted", events)
        self.assertNotIn("gateway", events)
        self.assertEqual(events[-2:], ["untrusted", f"fingerprint localhost {self.server.server_port} {self.digest}"])
        self.assertNotIn("configuration", events)

    def test_profile_trust_and_revoke(self):
        # Real TLS handshake with an untrusted CA and a hostname mismatch.
        profile = validate({"host": "127.0.0.1", "port": str(self.server.server_port),
                            "username": "test-user", "persistent": "1", "trusted-cert": "0" * 64})
        events = self.attempt(**profile)
        self.assertNotIn("gateway", events)
        self.assertEqual(events.count("untrusted"), 1)
        cert = Certificate.parse(events[-1].removeprefix("fingerprint "), profile)
        self.assertEqual(cert.digest, self.digest)
        trusted = cert.add_to(profile)
        events = self.attempt(**trusted)
        self.assertIn("gateway", events)
        self.assertNotIn("untrusted", events)
        self.assertEqual(self.server.result, "push")
        self.assertIn("untrusted", self.attempt(**profile))

    def test_real_certificate_dialog(self):
        """Exercise the Qt window through the real client, replacing only pkexec."""
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        os.environ["XDG_RUNTIME_DIR"] = self.tmp.name
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = "disabled:"
        from PySide6.QtTest import QTest
        from PySide6.QtWidgets import QApplication
        from frontforti.design import init_style
        from frontforti.storage import Settings
        from frontforti.window import Window
        app = QApplication.instance() or QApplication([])
        app.setQuitOnLastWindowClosed(False)
        init_style(app)
        profile = validate({"host": "127.0.0.1", "username": "test-user",
                            "port": str(self.server.server_port), "set-dns": "0", "set-routes": "0"})
        settings = Settings(Path(self.tmp.name) / "prefs" / "profiles.json", [profile])
        settings.save()
        w = Window(settings)
        w.show()
        self.server.result = None

        def wait_for(test):
            deadline = time.monotonic() + 5
            while not test() and time.monotonic() < deadline:
                QTest.qWait(10)
            self.assertTrue(test(), w.events)

        def connect():
            w.action.click()
            wait_for(lambda: w.secret is not None)
            w.secret.edit.setText("fixture-secret")
            w.secret.accept()
            wait_for(lambda: not w.session.active)

        try:
            with patch("frontforti.session.launch_command", return_value=[sys.executable, "-m", "tests.worker", binary]):
                connect()
                self.assertIsNone(self.server.result)
                self.assertIsNotNone(w.review)
                self.assertEqual(w.review.certificate.digest, self.digest)
                self.assertEqual("".join(w.review.digest.text().split()), self.digest)
                w.review.verified.click()
                w.review.trust.click()
                self.assertEqual(settings.load().current["trusted-cert"], self.digest)
                self.assertNotIn("fixture-secret", settings.path.read_text())
                self.assertFalse(w.session.active)
                connect()
                self.assertEqual(self.server.result, "push")
                self.assertEqual(w.session.state, "denied")
        finally:
            w.session.stop()
            w.hide()
            w.deleteLater()
            app.processEvents()

    def test_saml(self):
        events = self.attempt(auth="saml", realm="office x")
        self.assertIn(f"browser https://localhost:{self.server.server_port}/remote/saml/start?redirect=1&realm=office%20x", events)
        self.assertNotIn("password", events)

    def test_cookie(self):
        events = self.attempt(auth="cookie", **{"ca-file": self.ca})
        self.assertIn("authenticated", events)
        self.assertNotIn("password", events)


if __name__ == "__main__":
    binary = str(Path(sys.argv.pop(1)).resolve(strict=True))
    unittest.main(verbosity=2)
