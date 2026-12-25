"""Asynchronous GUI-side session and optional desktop pinentry."""

import os
import re
from urllib.parse import quote, unquote_to_bytes

from PySide6.QtCore import QObject, QProcess, QUrl, Signal

from . import bridge, config, storage

MESSAGES = {
    "idle": "Disconnected",
    "authorizing": "Approve the system authorization request.",
    "ready": "Starting OpenFortiVPN…",
    "managed": "Review the administrator configuration before connecting.",
    "password": "Enter your VPN password.",
    "otp": "Enter a one-time code from FortiToken Mobile or your provider.",
    "pin": "Enter your smart card PIN.",
    "pem": "Unlock your private key.",
    "cookie": "Enter the session cookie from your VPN provider.",
    "browser": "Finish signing in with your browser.",
    "submitting": "Signing in…",
    "gateway": "Connected to the gateway. Checking credentials…",
    "push": "Approve the FortiToken Mobile request if one arrives.",
    "delay": "Waiting to send the one-time code…",
    "authenticated": "Signed in. Requesting a tunnel…",
    "allocated": "Configuring the VPN tunnel…",
    "interface": "Network interface is up.",
    "resolving": "Resolving the gateway address.",
    "handshake": "Negotiating TLS with the gateway.",
    "verified": "The gateway passed standard certificate checks.",
    "exception-used": "The gateway matched a trusted fingerprint exception.",
    "fetching": "Fetching the VPN configuration.",
    "establishing": "Starting PPP.",
    "starting-io": "Starting tunnel traffic.",
    "setting-routes": "Applying the VPN routes.",
    "setting-dns": "Applying VPN DNS settings.",
    "accepted": "The gateway confirmed authentication.",
    "route-protection": "Setting a route for the VPN gateway.",
    "default-route": "Replacing the default route.",
    "half-routes": "Setting two /1 routes.",
    "dns-supplied": "The gateway supplied a DNS server.",
    "resolvconf": "Using resolvconf.",
    "direct-dns": "Updating resolv.conf directly.",
    "restore-routes": "Restoring routes.",
    "remove-dns": "Removing VPN nameservers.",
    "logout": "Signed out of the gateway.",
    "up": "Tunnel established.",
    "down": "Tunnel closed.",
    "reconnecting": "Tunnel closed. OpenFortiVPN will retry.",
    "stopping": "Closing the tunnel and restoring network settings…",
    "cancelled": "Authorization cancelled.",
    "polkit": "Authorization failed. Check that a desktop polkit agent is running.",
    "startfailed": "Could not start pkexec. Install polkit and a desktop authentication agent.",
    "helper": "Install FrontForti’s system helper before connecting. See the setup guide.",
    "mismatch": "The installed helper and app versions differ. Update both and reopen FrontForti.",
    "ca-changed": "The CA bundle needs approval. Review its digest in Edit profile and save again.",
    "profile-changed": "The saved profile changed or is unreadable. Reopen FrontForti to review it.",
    "missing": "Install OpenFortiVPN and pppd before connecting.",
    "invalid": "The helper rejected this configuration. Check the profile and file permissions.",
    "files": "Could not read the certificate or key. Check the files on the Security tab.",
    "proxy": "Check the desktop proxy. Use an HTTP host and port without credentials.",
    "username": "Enter a username of up to 64 bytes.",
    "allocation-failed": "Signed in, but the gateway could not allocate a VPN session.",
    "fetch-failed": "Could not retrieve the network configuration from the gateway.",
    "start-tunnel-failed": "The gateway could not start the VPN tunnel.",
    "untrusted": "The VPN gateway’s certificate could not be verified.",
    "trust-saved": "Certificate saved for this profile. Connect when you’re ready.",
    "denied": "Sign-in failed. Check your credentials and second factor.",
    "unreachable": "Could not reach the gateway. Check the address, port and network.",
    "resolve": "Could not resolve the gateway or proxy name.",
    "tls": "TLS failed. Check the certificates, key and TLS settings.",
    "samlfailed": "Browser sign-in failed or timed out.",
    "portbusy": "The SAML callback port is unavailable.",
    "ppp": "PPP failed. Check the installed pppd and profile settings.",
    "configuration": "OpenFortiVPN could not apply this configuration.",
    "challenge": "This sign-in challenge is unsupported. Ask IT which sign-in method to use.",
    "unsupported": "This client lacks a required option. Check Activity → Diagnostics.",
    "unavailable": "Cannot verify OpenFortiVPN capabilities. Check the installed client.",
    "outdated": "OpenFortiVPN 1.24.2 or later is required. Update the system client.",
    "routes": "Some VPN routes could not be applied. Check routing before sending traffic.",
    "resolver": "DNS settings may be incomplete. Check the system resolver.",
    "warning": "OpenFortiVPN reported a warning.",
    "error": "OpenFortiVPN reported an error.",
    "lost": "The VPN connection ended unexpectedly.",
    "forced": "OpenFortiVPN stopped responding. Check system routes and DNS before sending traffic.",
    "cleanup": "Network cleanup may be incomplete. Check system routes and DNS before sending traffic.",
    "failed": "Connection failed. Check the profile and activity details.",
    "pinentry": "Could not use the selected pinentry program.",
}
PROMPTS = {"password": "VPN password", "otp": "One-time code", "cookie": "Session cookie",
           "pem": "Key passphrase", "pin": "Smart card PIN"}
ERRORS = {"untrusted", "denied", "challenge", "unavailable", "outdated", "unsupported",
          "unreachable", "resolve", "tls", "samlfailed", "portbusy",
          "ppp", "configuration", "missing", "invalid", "files", "pinentry", "allocation-failed",
          "fetch-failed", "start-tunnel-failed"}
DETAILS = bridge.TRACE | {"resolving", "handshake", "verified", "exception-used", "fetching", "establishing",
           "starting-io", "setting-routes", "setting-dns"}
MANAGED_WARNINGS = {
    "legacy": "The file requests legacy TLS or changes OpenSSL’s security level.",
    "trust": "The file uses custom certificate trust settings.",
    "hooks": "A PPP peer file or plugin can run code as root.",
    "logging": "PPP debug logging may record sensitive data.",
    "credentials": "The administrator file supplies credentials.",
}


def pinentry_commands(event, profile):
    destination = f"{profile['host']}:{profile['port']}"
    if profile.get("trusted-cert"):
        destination += " (certificate exception enabled)"
    lines = ["SETTITLE FrontForti", f"SETDESC {PROMPTS[event]} for {destination}"]
    if event == "password" and profile.get("username"):
        # Use OpenFortiVPN's account hint. Never request external password caching.
        hint = "_".join((profile["username"], profile.get("realm", ""), profile["host"], "password"))
        lines.append("SETKEYINFO " + quote(hint, safe=""))
    lines.extend(["SETPROMPT " + PROMPTS[event], "GETPIN", "BYE", ""])
    return "\n".join(lines).encode()


def launch_command(profile):
    if not os.access("/usr/bin/pkexec", os.X_OK):
        return "startfailed"
    try:
        if not (bridge.trusted("/usr/lib/frontforti", True) and bridge.trusted(bridge.HELPER)
                and bridge.trusted("/usr/lib/frontforti/config.py") and os.access(bridge.HELPER, os.X_OK)):
            return "helper"
    except OSError:
        return "helper"
    try:
        if not bridge.trusted("/usr/lib/frontforti/linux_security.py"):
            return "mismatch"
    except OSError:
        return "mismatch"
    try:
        info = bridge.inspect_client(bridge.client_path())
    except OSError:
        return "missing"
    if problem := info.problem(profile):
        return problem
    return ["/usr/bin/pkexec", "--disable-internal-agent", bridge.HELPER]


class Session(QObject):
    changed = Signal(str)
    activity = Signal(str)
    prompt = Signal(str)
    browser = Signal(QUrl)
    managed_review = Signal(list)

    def __init__(self, parent=None, *, profile_valid=None):
        super().__init__(parent)
        self.profile_valid = profile_valid
        self.proc = QProcess(self)
        self.proc.setStandardErrorFile(QProcess.nullDevice())
        self.proc.readyReadStandardOutput.connect(self.receive)
        self.proc.finished.connect(self.finished)
        self.proc.errorOccurred.connect(self.process_error)
        self.entry = None
        self.active = False
        self.connected = False
        self.state = "idle"
        self.pending = ""
        self.issue = ""
        self.certificate = None

    def update(self, code):
        if code != "untrusted":
            self.certificate = None
        self.state = code
        self.activity.emit(code)
        self.changed.emit(code)

    def start(self, profile, username=None):
        if self.active:
            return
        self.profile = config.validate(profile)
        self.request = self.profile.copy()
        if username is not None:
            if not config.single_line(username, 64) or not username.strip():
                self.update("username")
                return
            self.request["username"] = username.strip()
        try:
            self.request = config.resolve_proxy(self.request, os.environ)
        except ValueError:
            self.update("proxy")
            return
        self.failure = self.issue = self.pending = ""
        self.was_up = self.connected = self.stopping = self.ready = False
        command = launch_command(self.request)
        if isinstance(command, str):
            self.update(command)
            return
        self.active = True
        self.update("authorizing")
        self.proc.start(command[0], command[1:])

    def process_error(self, error):
        if error == QProcess.ProcessError.FailedToStart:
            self.active = False
            self.update("startfailed")

    def check_profile(self):
        # Authorization and a credential prompt can each stay open for minutes.
        # Recheck the saved trust decisions at the point of use.
        if self.profile_valid is None or self.profile_valid(self.profile):
            return True
        self.stop("profile-changed")
        return False

    def receive(self):
        while self.proc.canReadLine():
            line = bytes(self.proc.readLine()).decode(errors="replace").rstrip("\n")
            if line in ("forced", "cleanup"):
                self.failure = line
                if line == "cleanup" and not self.stopping:
                    self.activity.emit(line)
                continue
            if self.stopping:
                continue
            event, _, value = line.partition(" ")
            if event == "ready" and (value != str(config.PROTOCOL) or self.ready):
                self.stop("mismatch")
                continue
            if not self.ready and event not in ("ready", "missing", "invalid"):
                self.stop("mismatch")
                continue
            if event == "managed":
                parts = value.split(" ")
                if (self.profile["auth"] != "system" or "host" in self.request or len(parts) < 2
                        or not config.valid_host(parts[0])
                        or not parts[1].isascii() or not parts[1].isdigit()
                        or not 1 <= len(parts[1]) <= 5 or not 1 <= int(parts[1]) <= 65535
                        or set(parts[2:]) - MANAGED_WARNINGS.keys()):
                    self.stop("invalid")
                    continue
                self.request.update(host=parts[0], port=parts[1])
                if parts[2:]:
                    self.update("managed")
                    self.managed_review.emit([MANAGED_WARNINGS[k] for k in parts[2:]])
                continue
            if event == "fingerprint":
                if self.failure == "untrusted" and self.ready:
                    self.certificate = config.Certificate.parse(value, self.request)
                continue
            if event not in MESSAGES:
                continue
            if event in (*PROMPTS, "ready", "browser") and not self.check_profile():
                continue
            if event == "ready" and not self.ready:
                self.ready = True
                try:
                    self.proc.write(storage.request_bytes(self.request))
                except storage.CertificateChanged:
                    self.stop("ca-changed")
                    continue
                except (OSError, ValueError):
                    self.stop("files")
                    continue
            elif event in PROMPTS:
                if self.pending or self.failure == "untrusted" or "host" not in self.request:
                    self.stop("invalid")
                    continue
                self.pending = event
                self.update(event)
                if "pinentry" in self.profile:
                    self.ask_pinentry(event)
                else:
                    self.prompt.emit(event)
                continue
            elif event == "browser":
                url = QUrl(value, QUrl.ParsingMode.StrictMode)
                if self.allowed_browser_url(url, value):
                    self.browser.emit(url)
                else:
                    self.stop("samlfailed")
                    continue
            elif event == "gateway":
                self.failure = self.issue = ""
                if self.profile["auth"] in ("password", "identity") and self.profile.get("no-ftm-push") != "1":
                    self.activity.emit("gateway")
                    event = "push"
            elif event == "up":
                self.was_up = self.connected = True
            elif event == "down":
                self.connected = False
                if self.profile.get("persistent", "0") != "0":
                    event = "reconnecting"
                if self.state == event:
                    continue
            elif event == "untrusted":
                # End the session before the GUI can offer to change trust.
                self.failure = event
                self.certificate = None
                continue
            elif event in ERRORS:
                if not self.failure:
                    self.failure = event
                self.activity.emit(event)
                continue
            elif event in DETAILS or event in ("warning", "error", "routes", "resolver"):
                if event in ("routes", "resolver"):
                    self.issue = MESSAGES[event]
                    if self.connected:
                        self.changed.emit("up")
                self.activity.emit(event)
                continue
            self.update(event)

    def allowed_browser_url(self, url, value):
        p = self.request
        if ("host" not in p or p["auth"] not in ("system", "saml") or not url.isValid()
                or url.scheme() != "https" or url.userInfo() or url.hasFragment()
                or url.host(QUrl.ComponentFormattingOption.EncodeUnicode).lower() != p["host"].lower()
                or url.port() != int(p["port"]) or url.path() != "/remote/saml/start"):
            return False
        if p["auth"] == "saml":
            return value == config.saml_url(p)
        # The realm stays in the root-owned file. Only an encoded realm
        # may follow the fixed URL at the announced managed gateway.
        base = config.saml_url(p)
        return bool(re.fullmatch(re.escape(base) + r"(?:&realm=(?:[A-Za-z0-9_.~-]|%[0-9A-Fa-f]{2}){1,63})?", value))

    def answer(self, value):
        if not self.active or not self.pending or self.stopping:
            return False
        if ((not value and self.pending != "password")
                or not config.single_line(value, config.SECRET_LIMITS[self.pending])):
            return False
        if not self.check_profile():
            return False
        self.proc.write(value.encode() + b"\n")
        self.pending = ""
        self.update("submitting")
        return True

    def ask_pinentry(self, event):
        # Assuan over private pipes, run in the desktop user's session only.
        program = "/usr/bin/" + self.profile["pinentry"]
        target = os.path.realpath(program)
        try:
            if not target.startswith("/usr/bin/") or not bridge.trusted(target) or not os.access(target, os.X_OK):
                self.stop("pinentry")
                return
        except OSError:
            self.stop("pinentry")
            return
        child = QProcess(self)
        self.entry = child
        child.setStandardErrorFile(QProcess.nullDevice())
        child.finished.connect(lambda *_: self.pinentry_done(child))
        child.errorOccurred.connect(lambda error: self.pinentry_error(child, error))
        child.start(program, [])
        child.write(pinentry_commands(event, self.request))
        child.closeWriteChannel()

    def pinentry_error(self, child, error):
        if child is self.entry and error == QProcess.ProcessError.FailedToStart:
            self.stop("pinentry")

    def pinentry_done(self, child):
        if child is not self.entry:
            return
        self.entry = None
        child.deleteLater()
        records = bytes(child.readAllStandardOutput()).splitlines()
        if child.exitStatus() != QProcess.ExitStatus.NormalExit or child.exitCode() != 0:
            self.stop("pinentry")
            return
        if any(line.startswith(b"ERR ") for line in records):
            self.stop()
            return
        try:
            data = b"".join(unquote_to_bytes(s[2:]) for s in records if s.startswith(b"D "))
            if data and self.answer(data.decode()):
                return
        except UnicodeError:
            pass
        self.stop("pinentry")

    def clear_entry(self):
        if self.entry is not None:
            child, self.entry = self.entry, None
            child.kill()
            child.deleteLater()

    def confirm_managed(self, approved):
        if not self.active or self.state != "managed":
            return
        if not approved:
            self.stop()
            return
        if not self.check_profile():
            return
        self.proc.write(b"continue\n")
        self.update("ready")

    def stop(self, failure=""):
        if not self.active or self.stopping:
            return
        self.stopping = True
        self.failure = failure
        self.pending = ""
        self.clear_entry()
        self.update("stopping")
        self.proc.closeWriteChannel()

    def finished(self, exit_code, _status):
        self.receive()
        self.clear_entry()
        self.active = self.connected = False
        self.pending = ""
        self.request = {}
        if _status == QProcess.ExitStatus.CrashExit or exit_code == 0:
            self.certificate = None
        if _status == QProcess.ExitStatus.CrashExit and self.was_up:
            code = "cleanup"
        elif self.stopping:
            code = self.failure or "idle"
        elif not self.ready and exit_code in (126, 127):
            code = "cancelled" if exit_code == 126 else "polkit"
        else:
            code = self.failure or ("lost" if self.was_up else "failed")
        self.update(code)
