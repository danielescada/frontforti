"""Profile settings, short-lived sign-in prompts and session history."""

import os
import re
import subprocess
from PySide6.QtCore import Qt, QRect
from PySide6.QtGui import QFontDatabase, QPainter
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout,
                               QFrame, QPlainTextEdit,
                               QHBoxLayout, QLineEdit, QMessageBox, QPushButton, QScrollArea,
                               QSizePolicy, QTabWidget, QVBoxLayout, QWidget)

from . import bridge, config, storage
from .design import icon, label
from .session import DETAILS, MESSAGES, PROMPTS


def button(text, role=""):
    item = QPushButton(text)
    item.setObjectName(role)
    item.setAutoDefault(False)
    item.setCursor(Qt.CursorShape.PointingHandCursor)
    return item


class Choice(QComboBox):
    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        icon("down", self.palette().text().color().name()).paint(
            painter, QRect(self.width() - 26, (self.height() - 16) // 2, 16, 16))
        painter.end()


def digest_label(digest):
    """All 64 digits remain visible, including on narrow displays."""
    groups = [digest[i:i + 8] for i in range(0, 64, 8)]
    view = label(" ".join(groups[:4]) + "\n" + " ".join(groups[4:]))
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setPixelSize(15)
    view.setFont(font)
    view.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
    view.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse |
                                 Qt.TextInteractionFlag.TextSelectableByKeyboard)
    view.setAccessibleName("SHA-256 " + digest)
    view.setMinimumSize(view.sizeHint())
    return view


def destination_label(value, width):
    """Keep DNS suffixes and ports visible even when the label has no spaces."""
    name = label("", "caption")
    name.ensurePolished()
    lines = [""]
    for char in value:
        if name.fontMetrics().horizontalAdvance(lines[-1] + char) > width:
            lines.append("")
        lines[-1] += char
    name.setText("\n".join(lines))
    name.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
    return name


class CertificateDialog(QDialog):
    """Review only the certificate reported by the completed session."""

    def __init__(self, parent, profile, certificate, *, temporary=False):
        super().__init__(parent)
        self.setWindowTitle("Review gateway certificate")
        self.setFixedWidth(498)
        self.certificate = certificate
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(12)
        layout.addWidget(label("Certificate verification failed", "title"))
        layout.addWidget(label("OpenFortiVPN couldn’t verify this gateway’s identity.",
                               "hint", True))
        box = QFrame()
        box.setObjectName("card")
        details = QVBoxLayout(box)
        details.setContentsMargins(16, 14, 16, 16)
        details.setSpacing(7)
        for caption, value in (("Profile", profile.get("name") or profile.get("system")),
                               ("Gateway", f"{certificate.host}:{certificate.port}"),
                               ("TLS server name", profile.get("sni"))):
            if not value:
                continue
            row = QHBoxLayout()
            key = label(caption, "muted")
            key.setMinimumWidth(85)
            row.addWidget(key, 0, Qt.AlignmentFlag.AlignTop)
            name = destination_label(value, 290)
            row.addWidget(name, 1)
            details.addLayout(row)
        heading = QHBoxLayout()
        heading.addWidget(label("SHA-256 fingerprint", "muted"))
        heading.addStretch()
        self.copy = button("Copy", "flat")
        self.copy.setAccessibleName("Copy SHA-256 fingerprint")
        self.copy.clicked.connect(self.copy_digest)
        heading.addWidget(self.copy)
        details.addLayout(heading)
        self.digest = digest_label(certificate.digest)
        details.addWidget(self.digest)
        layout.addWidget(box)
        allowed = not temporary and certificate.can_trust(profile)
        if temporary:
            layout.addWidget(label("Import and save the profile before adding any independently "
                                   "verified certificate exceptions.", "hint", True))
        elif profile["auth"] == "system":
            layout.addWidget(label("Your administrator manages this configuration. Ask them to check "
                                   "the fingerprint and update the system file.", "hint", True))
        elif not allowed:
            layout.addWidget(label("This fingerprint is already listed. Ask your administrator to "
                                   "check why verification failed.", "hint", True))
        else:
            if config.fingerprints(profile):
                layout.addWidget(label("This certificate differs from the ones you’ve trusted. "
                                       "Saving it keeps the existing exceptions.", "issue", True))
            layout.addWidget(label("Compare all 64 digits with your administrator over a separate, "
                                   "trusted channel. If you’re unsure, cancel.", "hint", True))
            layout.addWidget(label("This profile will accept this exact certificate even if its name, "
                                   "issuer or dates fail verification.", "muted", True))
            self.reference = QLineEdit()
            self.reference.setAccessibleName("Independently supplied SHA-256 fingerprint")
            self.reference.setPlaceholderText("Optional · Paste your administrator’s fingerprint to compare")
            self.reference.textChanged.connect(self.compare)
            layout.addWidget(self.reference)
            self.comparison = label("", "issue", True)
            self.comparison.hide()
            layout.addWidget(self.comparison)
        self.verified = QCheckBox("I verified the full fingerprint independently.")
        self.verified.setVisible(allowed)
        layout.addWidget(self.verified)
        actions = QHBoxLayout()
        actions.addStretch()
        cancel = button("Cancel" if allowed else "Close")
        cancel.setDefault(True)
        cancel.clicked.connect(self.reject)
        actions.addWidget(cancel)
        self.trust = button("Trust for this profile", "primary")
        self.trust.setVisible(allowed)
        self.trust.setEnabled(False)
        self.verified.toggled.connect(self.trust.setEnabled)
        self.trust.clicked.connect(self.accept)
        actions.addWidget(self.trust)
        layout.addLayout(actions)
        cancel.setFocus()
        self.ensurePolished()
        self.setMinimumHeight(layout.totalHeightForWidth(self.width()))

    def compare(self, text):
        self.verified.setChecked(False)
        expected = "".join(text.split())
        match = False
        if expected:
            try:
                match = ("," not in expected and
                         config.normalize_digests(expected) == self.certificate.digest)
            except ValueError:
                pass
        self.verified.setEnabled(not text or match)
        self.comparison.setText("Fingerprints match." if match else "No exact match. Do not trust this certificate.")
        self.comparison.setObjectName("muted" if match else "issue")
        self.comparison.style().polish(self.comparison)
        self.comparison.setVisible(bool(text))
        self.setMinimumHeight(self.layout().totalHeightForWidth(self.width()))
        self.adjustSize()

    def copy_digest(self):
        QApplication.clipboard().setText(self.certificate.digest)
        self.copy.setText("Copied")

    def accept(self):
        if (self.verified.isEnabled() and self.verified.isChecked()
                and self.trust.isVisible() and self.trust.isEnabled()):
            super().accept()


class ExceptionsDialog(QDialog):
    """Revoke individual certificate exceptions before saving the profile."""

    def __init__(self, parent, digests):
        super().__init__(parent)
        self.setWindowTitle("Trusted certificates")
        self.resize(492, 372)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.addWidget(label("Trusted certificates", "title"))
        layout.addWidget(label("Save the profile to apply removals.", "muted"))
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        page = QWidget()
        rows = QVBoxLayout(page)
        self.digests = digests.copy()
        for value in digests:
            card = QFrame()
            card.setObjectName("card")
            row = QHBoxLayout(card)
            row.addWidget(digest_label(value))
            remove = button("Remove", "danger")
            remove.clicked.connect(lambda _, v=value, w=card: self.remove(v, w))
            row.addWidget(remove)
            rows.addWidget(card)
        self.empty = label("No exceptions left.", "muted")
        self.empty.hide()
        rows.addWidget(self.empty)
        rows.addStretch()
        scroll.setWidget(page)
        layout.addWidget(scroll)
        controls = QHBoxLayout()
        controls.addStretch()
        for title, callback in (("Cancel", self.reject), ("Done", self.accept)):
            item = button(title)
            item.clicked.connect(callback)
            controls.addWidget(item)
        layout.addLayout(controls)

    def remove(self, digest, widget):
        self.digests.remove(digest)
        widget.hide()
        self.empty.setVisible(not self.digests)


class ProfileDialog(QDialog):
    REMOVE = 2

    def __init__(self, parent, profile=None, editing=False, note="", review=None, *, once=False):
        super().__init__(parent)
        self.setWindowTitle("Connect once" if once else "Edit profile" if editing else "Add profile")
        self.setMinimumWidth(485)
        self.resize(534, min(625, self.screen().availableGeometry().height() - 70))
        self.editing = editing
        self.original = profile or {}
        self.fields = {}
        self.forms = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 18)
        layout.setSpacing(14)
        layout.addWidget(label(self.windowTitle(), "title"))
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs, 1)
        self.page("Connection")
        if note:
            self.hint(note)
        if review:
            self.review = review
            inspect = button("Review omitted settings…", "flat")
            inspect.clicked.connect(self.review_import)
            self.form.addRow(inspect)
        self.field("name", "Profile name", "Optional")
        self.choice("auth", "Sign-in method", {k: v for k, v in config.AUTH.items() if not once or k != "system"})
        self.field("system", "File name", "config")
        self.system_hint = self.hint("Use a trusted, root-owned file in /etc/openfortivpn. "
                                     "This file controls the gateway and all privileged settings.")
        self.field("host", "Gateway", "vpn.example.com")
        self.field("port", "Port", default="443")
        self.field("username", "Username", "Ask each time if blank")
        self.field("realm", "Realm", "Optional")
        self.field("saml-login", "Callback port", default="8020")
        token = self.choice("no-ftm-push", "FortiToken Mobile",
                            {"0": "Push when available", "1": "Use one-time code",
                             "early": "Enter code before connecting"})
        if self.original.get("otp-before") == "1":
            token.setCurrentIndex(token.findData("early"))
        self.choice("pinentry", "Secret entry", {"": "FrontForti", **{v: v for v in config.CHOICES["pinentry"]}})
        self.method_hint = self.hint("")
        self.page("Network")
        self.check("set-routes", "Set VPN routes", True)
        self.check("half-internet-routes", "Use two /1 routes for a full tunnel")
        self.check("set-dns", "Apply VPN DNS servers", True)
        self.tristate("use-resolvconf", "Use resolvconf")
        self.check("pppd-use-peerdns", "Let pppd request peer DNS")
        self.hint("To leave DNS unchanged, turn off both DNS options.")
        self.field("ifname", "Bind to interface", "e.g. enp1s0")
        self.field("proxy", "HTTP proxy", "proxy.example.com:8080")
        self.desktop_proxy = QCheckBox("Use the desktop HTTP proxy environment")
        self.desktop_proxy.setChecked(self.original.get("proxy") == "environment")
        if self.desktop_proxy.isChecked():
            self.fields["proxy"].clear()
            self.fields["proxy"].setDisabled(True)
        self.desktop_proxy.toggled.connect(self.fields["proxy"].setDisabled)
        self.form.addRow(self.desktop_proxy)
        self.field("persistent", "Retry interval (s)", "0 disables reconnection")
        self.hint("Retries stop if the gateway denies sign-in or its certificate fails verification.")
        self.page("Security")
        self.choice("min-tls", "Minimum TLS", {"1.2": "TLS 1.2", "1.3": "TLS 1.3"})
        self.field("sni", "TLS server name", "Defaults to the gateway")
        self.field("ca-file", "CA bundle", "System trust store", browse=True)
        self.field("user-cert", "Client certificate", "PEM file or pkcs11:", browse=True)
        self.field("user-key", "Private key", "PEM file", browse=True)
        self.field("trusted-cert", "Trusted SHA-256", "Comma-separated fingerprints")
        self.hint("Fingerprints also allow certificates that fail normal validation. "
                  "Verify each one with your administrator over a separate channel.")
        self.field("cipher-list", "Cipher list", "OpenSSL default for TLS 1.2")
        self.page("Advanced")
        self.field("otp-prompt", "OTP prompt prefix", "Please")
        self.field("otp-delay", "OTP delay (s)", "0")
        self.field("pppd-ifname", "PPP interface", "e.g. ppp1")
        self.field("pppd-ipparam", "PPP IP parameter")
        self.tristate("pppd-accept-remote", "Accept remote IP")
        self.field("user-agent", "User agent")
        self.field("hostcheck", "Host check")
        self.field("check-virtual-desktop", "Virtual desktop")
        self.choice("verbosity", "Activity detail", {"normal": "Normal", "quiet": "Quiet",
                                                     "detailed": "Detailed (filtered)"})
        self.check("use-syslog", "Send sanitized session events to syslog")
        self.hint("Use an administrator configuration for PPP plugins, peer files, debug logs or legacy TLS.")
        self.error = label("", "issue", True)
        self.error.hide()
        layout.addWidget(self.error)
        controls = QHBoxLayout()
        layout.addLayout(controls)
        if editing:
            remove = button("Delete", "danger")
            remove.clicked.connect(self.remove)
            controls.addWidget(remove)
        controls.addStretch()
        cancel = button("Cancel")
        cancel.clicked.connect(self.reject)
        controls.addWidget(cancel)
        save = button("Connect once" if once else "Save profile", "primary")
        save.setDefault(True)
        save.clicked.connect(self.accept)
        controls.addWidget(save)
        self.fields["auth"].currentIndexChanged.connect(self.sync)
        self.sync()

    def page(self, name):
        area = QScrollArea()
        area.setWidgetResizable(True)
        page = QWidget()
        page.setObjectName("page")
        self.form = QFormLayout(page)
        self.form.setContentsMargins(2, 19, 10, 10)
        self.form.setHorizontalSpacing(18)
        self.form.setVerticalSpacing(12)
        self.form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self.form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        area.setWidget(page)
        self.tabs.addTab(area, name)

    def add(self, key, title, widget, row=None):
        widget.setAccessibleName(title)
        widget.setObjectName(key)
        self.fields[key] = widget
        self.forms[key] = (self.form, self.form.rowCount(), self.tabs.count() - 1)
        if isinstance(widget, QCheckBox):
            self.form.addRow(widget)
        else:
            self.form.addRow(title, row or widget)

    def field(self, key, title, placeholder="", default="", browse=False):
        edit = QLineEdit(self.original.get(key, default))
        edit.setPlaceholderText(placeholder)
        row = None
        if key == "trusted-cert":
            row = QHBoxLayout()
            row.setSpacing(5)
            row.addWidget(edit)
            manage = button("Manage")
            manage.setEnabled(bool(edit.text()))
            edit.textChanged.connect(lambda value: manage.setEnabled(bool(value.strip())))
            manage.clicked.connect(self.manage_exceptions)
            row.addWidget(manage)
        elif browse:
            row = QHBoxLayout()
            row.setSpacing(5)
            row.addWidget(edit)
            pick = button("…")
            pick.setAccessibleName("Choose " + title.lower())
            pick.setToolTip("Choose file")
            pick.clicked.connect(lambda: self.choose_file(title, edit))
            row.addWidget(pick)
        self.add(key, title, edit, row)

    def review_import(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Omitted settings")
        dialog.resize(500, 340)
        layout = QVBoxLayout(dialog)
        layout.addWidget(label("Re-select local credentials and verify fingerprints independently "
                               "on the Security tab. Only restore options you recognize.", "hint", True))
        preview = QPlainTextEdit()
        preview.setReadOnly(True)
        preview.setPlainText("\n".join(f"{k} = {v}" for k, v in self.review.items()))
        layout.addWidget(preview)
        choices = {}
        for key, title in (("proxy", "HTTP proxy"), ("ifname", "Network interface"),
                           ("pinentry", "Secret entry"), ("use-syslog", "Filtered syslog")):
            if key in self.review:
                choices[key] = QCheckBox(title)
                layout.addWidget(choices[key])
        done = button("Apply selected" if choices else "Close", "primary")
        done.clicked.connect(dialog.accept)
        layout.addWidget(done)
        if dialog.exec():
            for key, choice in choices.items():
                if not choice.isChecked():
                    continue
                value = self.review[key]
                field = self.fields[key]
                if key == "proxy":
                    self.desktop_proxy.setChecked(value == "environment")
                    field.setText("" if value == "environment" else value)
                elif key == "pinentry":
                    field.setCurrentIndex(field.findData(value))
                elif key == "use-syslog":
                    field.setChecked(value == "1")
                else:
                    field.setText(value)
        dialog.deleteLater()

    def manage_exceptions(self):
        edit = self.fields["trusted-cert"]
        try:
            values = config.normalize_digests(edit.text()).split(",")
        except ValueError as e:
            self.error.setText(str(e))
            self.error.show()
            return
        dialog = ExceptionsDialog(self, values)
        if dialog.exec():
            edit.setText(",".join(dialog.digests))
        dialog.deleteLater()

    def choice(self, key, title, choices):
        box = Choice()
        for value, name in choices.items():
            box.addItem(name, value)
        box.setCurrentIndex(max(0, box.findData(self.original.get(key, ""))))
        self.add(key, title, box)
        return box

    def tristate(self, key, title):
        self.choice(key, title, {"": "Client default", "1": "Yes", "0": "No"})

    def check(self, key, title, default=False):
        check = QCheckBox(title)
        check.setChecked(self.original.get(key, str(int(default))) == "1")
        self.add(key, title, check)

    def hint(self, text):
        widget = label(text, "muted", True)
        widget.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.form.addRow(widget)
        return widget

    def choose_file(self, title, edit):
        path, _ = QFileDialog.getOpenFileName(self, title)
        if path:
            edit.setText(path)

    def sync(self):
        auth = self.fields["auth"].currentData()
        system = auth == "system"
        for i in range(1, self.tabs.count()):
            self.tabs.setTabEnabled(i, not system)
        self.system_hint.setVisible(system)
        self.method_hint.setText({
            "password": "You’ll be asked for your VPN password when you connect. "
                        "Approve only sign-ins you started.",
            "identity": "Send only the username. Choose this for a certificate or gateway "
                        "that requires an account name without a password.",
            "cookie": "You’ll be asked for the SVPNCOOKIE value when you connect.",
            "cert": "Select the client certificate and key on the Security tab.",
            "saml": "Complete sign-in in your default browser. The callback listens on this computer.",
            "system": "Your administrator controls the sign-in method.",
        }[auth])
        for key, show in (("system", system), ("host", not system), ("port", not system),
                          ("username", auth in ("password", "identity")), ("realm", not system),
                          ("no-ftm-push", auth in ("password", "identity", "cert")), ("saml-login", auth == "saml")):
            form, row, _ = self.forms[key]
            form.setRowVisible(row, show)

    def remove(self):
        if QMessageBox.question(self, "Delete profile", "Delete this saved profile?",
                                defaultButton=QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes:
            self.done(self.REMOVE)

    def collect(self):
        p = {}
        for key, widget in self.fields.items():
            form, row, tab = self.forms[key]
            if not self.tabs.isTabEnabled(tab) or not form.isRowVisible(row):
                continue
            if isinstance(widget, QComboBox):
                value = widget.currentData()
            elif isinstance(widget, QCheckBox):
                value = str(int(widget.isChecked()))
            else:
                value = widget.text().strip()
            if value:
                p[key] = value
        if p.get("no-ftm-push") == "early":
            p["no-ftm-push"] = p["otp-before"] = "1"
        if p["auth"] != "system" and self.desktop_proxy.isChecked():
            p["proxy"] = "environment"
        return config.validate(p)

    def accept(self):
        try:
            self.profile = self.collect()
            if "ca-file" in self.profile:
                self.profile["ca-sha256"] = storage.ca_digest(self.profile["ca-file"])
            for key in ("user-cert", "user-key"):
                if self.profile.get(key, "").startswith("/"):
                    storage.read_pem(key, self.profile[key])
        except OSError:
            self.error.setText("Check the certificate and key paths and file permissions.")
            self.error.show()
            self.tabs.setCurrentIndex(2)
            return
        except ValueError as e:
            self.error.setText(str(e))
            self.error.show()
            return
        destination_changed = any(self.profile.get(k) != self.original.get(k)
                                  for k in ("host", "port", "sni"))
        previous = set(config.fingerprints(self.original)) if self.editing else set()
        current = set(config.fingerprints(self.profile))
        if destination_changed and current & previous:
            self.error.setText("Remove the old gateway’s fingerprints on the Security tab "
                               "before changing the gateway, port or TLS server name.")
            self.error.show()
            self.tabs.setCurrentIndex(2)
            return
        new_ca = self.profile.get("ca-file") and (not self.editing or destination_changed
                 or any(self.profile[k] != self.original.get(k) for k in ("ca-file", "ca-sha256")))
        new_identity = self.profile.get("user-cert") and (not self.editing or destination_changed
                 or any(self.profile.get(k) != self.original.get(k) for k in ("user-cert", "user-key")))
        if current - previous or new_ca or new_identity:
            trust_dialog = QMessageBox(self)
            trust_dialog.setWindowTitle("Review certificates")
            trust_dialog.setTextFormat(Qt.TextFormat.PlainText)
            trust_dialog.setText(f"Confirm trust for {self.profile['host']}:{self.profile['port']}.")
            warnings = []
            if new_identity:
                warnings.append("This gateway may request your client certificate or smart card.")
            if new_ca:
                warnings.append("This CA file replaces system trust. Verify the file’s SHA-256 digest.")
            if current - previous:
                warnings.append("These fingerprints allow certificates that fail verification.")
            trust_dialog.setInformativeText("\n".join(warnings) +
                "\nCheck the details independently before saving.")
            details = [f"{k} = {self.profile[k]}" for k in ("ca-file", "ca-sha256", "user-cert", "user-key")
                       if k in self.profile]
            trust_dialog.setDetailedText("\n".join([*details, *sorted(current)]))
            trust_dialog.setStandardButtons(QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Cancel)
            trust_dialog.setDefaultButton(QMessageBox.StandardButton.Cancel)
            if trust_dialog.exec() != QMessageBox.StandardButton.Save:
                self.tabs.setCurrentIndex(2)
                return
        super().accept()


class AdministratorDraft(QDialog):
    """Export a reviewable file without installing or executing it."""

    def __init__(self, parent, profile):
        super().__init__(parent)
        self.profile = profile
        self.setWindowTitle("Export for administrator")
        self.setMinimumWidth(500)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)
        layout.addWidget(label("Administrator configuration", "title"))
        layout.addWidget(label("Add optional PPP settings to a copy of this profile. "
                               "An administrator must review and install the file separately.", "hint", True))
        form = QFormLayout()
        self.peer = QLineEdit()
        self.peer.setPlaceholderText("Name under /etc/ppp/peers")
        self.plugin = QLineEdit()
        self.plugin.setPlaceholderText("/usr/lib/pppd/…/plugin.so")
        self.log = QLineEdit()
        self.log.setPlaceholderText("Leave blank to disable debug logs")
        form.addRow("PPP peer file", self.peer)
        form.addRow("PPP plugin", self.plugin)
        form.addRow("Debug log name", self.log)
        layout.addLayout(form)
        layout.addWidget(label("Peer files and plugins can run code as root. PPP debug logs may contain "
                               "sensitive data. The log path is /var/log/frontforti-NAME.log.", "muted", True))
        self.preview = QPlainTextEdit()
        self.preview.setAccessibleName("Configuration preview")
        self.preview.setReadOnly(True)
        layout.addWidget(self.preview)
        controls = QHBoxLayout()
        controls.addStretch()
        cancel = button("Cancel")
        cancel.clicked.connect(self.reject)
        controls.addWidget(cancel)
        self.export = button("Save draft…", "primary")
        self.export.clicked.connect(self.accept)
        controls.addWidget(self.export)
        layout.addLayout(controls)
        for widget in (self.peer, self.plugin, self.log):
            widget.textChanged.connect(self.refresh)
        self.refresh()

    def refresh(self):
        try:
            self.data = config.administrator_draft(self.profile, self.peer.text().strip(),
                                                   self.plugin.text().strip(), self.log.text().strip())
            self.preview.setPlainText(self.data)
            self.export.setEnabled(True)
        except ValueError as e:
            self.data = ""
            self.preview.setPlainText(str(e))
            self.export.setEnabled(False)


class SecretDialog(QDialog):
    def __init__(self, parent, session, key):
        super().__init__(parent)
        self.session = session
        self.setWindowTitle(PROMPTS[key])
        self.setMinimumWidth(390)
        self.setMaximumWidth(470)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 22)
        layout.setSpacing(14)
        layout.addWidget(label(PROMPTS[key], "title"))
        p = session.request
        layout.addWidget(destination_label(f"{p['host']}:{p['port']}", 330))
        if p.get("username"):
            layout.addWidget(destination_label(p["username"], 330))
        if p.get("trusted-cert"):
            layout.addWidget(label("This profile accepts a certificate exception. Check the gateway "
                                   "before entering credentials.", "issue", True))
        layout.addWidget(label(MESSAGES[key], "hint", True))
        self.edit = QLineEdit()
        self.edit.setAccessibleName(PROMPTS[key])
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.setInputMethodHints(Qt.InputMethodHint.ImhHiddenText | Qt.InputMethodHint.ImhNoPredictiveText
                                      | Qt.InputMethodHint.ImhSensitiveData)
        layout.addWidget(self.edit)
        self.error = label(f"Enter a single line of up to {config.SECRET_LIMITS[key]} bytes.", "issue", True)
        self.error.hide()
        layout.addWidget(self.error)
        actions = QHBoxLayout()
        layout.addLayout(actions)
        actions.addStretch()
        cancel = button("Cancel")
        cancel.clicked.connect(self.reject)
        actions.addWidget(cancel)
        submit = button("Continue", "primary")
        submit.setDefault(True)
        submit.clicked.connect(self.accept)
        actions.addWidget(submit)
        self.edit.setFocus()

    def accept(self):
        if not self.session.answer(self.edit.text()):
            self.error.show()
            return
        self.edit.clear()
        super().accept()

    def reject(self):
        self.edit.clear()
        super().reject()


class Activity(QDialog):
    """Predefined events only. Verbosity changes the view, never the client log level."""

    def __init__(self, parent):
        super().__init__(parent)
        self.events = parent.events
        self.setWindowTitle("Connection activity")
        self.resize(500, 414)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        header = QHBoxLayout()
        header.addWidget(label("Connection activity", "title"))
        self.level = Choice()
        self.level.setAccessibleName("Activity detail")
        self.level.addItems(["Quiet", "Normal", "Detailed"])
        self.level.setCurrentIndex({"quiet": 0, "normal": 1, "detailed": 2}[
            (parent.settings.current or {}).get("verbosity", "normal")])
        header.addWidget(self.level)
        layout.addLayout(header)
        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        layout.addWidget(self.view)
        self.refresh()
        self.level.currentIndexChanged.connect(self.refresh)
        parent.session.activity.connect(self.refresh)
        try:
            self.binary = bridge.client_path()
        except OSError:
            self.binary = None
        version = self.info("--version") if self.binary else "missing"
        helper = "installed" if os.access(bridge.HELPER, os.X_OK) else "missing"
        tray = "Tray available" if parent.tray.isVisible() else "No tray detected"
        layout.addWidget(label(f"FrontForti {QApplication.applicationVersion()}  ·  OpenFortiVPN {version}",
                               "muted", True))
        layout.addWidget(label(f"Helper {helper}  ·  {tray}", "muted", True))
        release = re.fullmatch(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:[-+].*)?", version)
        if release and tuple(map(int, release.groups())) < (1, 24, 2):
            layout.addWidget(label("OpenFortiVPN 1.24.2 includes additional security fixes. "
                                   "Check for an approved update or backported fixes.", "issue", True))
        layout.addWidget(label("Activity is cleared when you quit.", "muted"))
        row = QHBoxLayout()
        help_button = button("Client help", "flat")
        help_button.setEnabled(bool(self.binary))
        help_button.clicked.connect(self.show_help)
        row.addWidget(help_button)
        row.addStretch()
        done = button("Done")
        done.clicked.connect(self.accept)
        row.addWidget(done)
        layout.addLayout(row)

    def info(self, option):
        try:
            return subprocess.check_output([self.binary, option], stdin=subprocess.DEVNULL,
                                           stderr=subprocess.STDOUT, timeout=2).decode(errors="replace").strip()
        except (OSError, subprocess.SubprocessError):
            return "unavailable"

    def show_help(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("OpenFortiVPN client help")
        dialog.resize(730, 515)
        layout = QVBoxLayout(dialog)
        view = QPlainTextEdit(self.info("--help"))
        view.setReadOnly(True)
        layout.addWidget(view)
        dialog.exec()
        dialog.deleteLater()

    def refresh(self):
        hidden = set()
        if self.level.currentIndex() < 2:
            hidden.update(DETAILS)
            hidden.update(("interface", "allocated", "ready", "submitting", "delay"))
        if self.level.currentIndex() == 0:
            hidden.update((*PROMPTS, "gateway", "authorizing", "stopping", "authenticated", "push", "browser"))
        lines = [line for code, line in self.events if code not in hidden]
        self.view.setPlainText("\n".join(lines) or "No activity to show.")
        self.view.moveCursor(self.view.textCursor().MoveOperation.End)
