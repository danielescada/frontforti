"""Main window, profile selection, session history and tray controls."""

from collections import deque
from dataclasses import replace
from datetime import datetime
from pathlib import Path
import time

from PySide6.QtCore import QPoint, QSize, Qt, QTimer
from PySide6.QtGui import QDesktopServices, QKeySequence, QShortcut
from PySide6.QtWidgets import (QApplication, QDialog, QFileDialog, QFrame, QHBoxLayout, QInputDialog, QMenu,
                               QMessageBox, QSizePolicy, QSystemTrayIcon,
                               QVBoxLayout, QWidget)

from . import config, storage
from .design import PALETTES, TunnelArt, apply_theme, icon, label
from .dialogs import Activity, AdministratorDraft, CertificateDialog, ProfileDialog, SecretDialog, button
from .session import MESSAGES, PROMPTS, Session


def centered(text, role, wrap=False):
    item = label(text, role, wrap)
    item.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return item


def divider():
    line = QWidget()
    line.setObjectName("divider")
    line.setFixedHeight(1)
    return line


def tool(name, callback):
    item = button("", "tool")
    item.setAccessibleName(name)
    item.setToolTip(name)
    item.setFixedSize(36, 36)
    item.setIconSize(QSize(20, 20))
    item.clicked.connect(callback)
    return item


def elide(item, text, width):
    item.setToolTip(text)
    return item.fontMetrics().elidedText(text, Qt.TextElideMode.ElideMiddle, width)


class Window(QWidget):
    def __init__(self, settings, can_relaunch=False, session=None):
        super().__init__()
        self.settings = settings
        self.can_relaunch = can_relaunch
        self.session = session or Session(self, profile_valid=self.profile_valid)
        self.quitting = False
        self.url = None
        self.secret = None
        self.review = None
        self.attempt_index = None
        self.temporary = None
        self.temporary_result = ""
        self.events = deque(maxlen=120)
        self.connected_since = 0
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self.duration)
        self.setObjectName("main")
        self.setWindowTitle("FrontForti")
        self.setMinimumWidth(405)
        self.resize(462, 545)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        header = QHBoxLayout()
        header.setContentsMargins(23, 16, 18, 4)
        header.setSpacing(7)
        self.logo = label("")
        header.addWidget(self.logo)
        header.addWidget(label("FrontForti", "brand"))
        header.addStretch()
        self.history = tool("Connection activity", self.show_history)
        self.more = tool("More options", self.more_menu)
        header.addWidget(self.history)
        header.addWidget(self.more)
        outer.addLayout(header)
        self.art = TunnelArt()
        outer.addWidget(self.art, 2)
        content = QVBoxLayout()
        content.setContentsMargins(28, 0, 28, 0)
        content.setSpacing(0)
        self.headline = centered("", "headline")
        self.detail = centered("", "hint", True)
        content.addWidget(self.headline)
        content.addSpacing(7)
        content.addWidget(self.detail)
        self.browser_link = button("Open sign-in page", "flat")
        self.browser_link.clicked.connect(self.open_browser)
        content.addWidget(self.browser_link, 0, Qt.AlignmentFlag.AlignHCenter)
        self.review_link = button("Review certificate", "flat")
        self.review_link.clicked.connect(self.review_certificate)
        content.addWidget(self.review_link, 0, Qt.AlignmentFlag.AlignHCenter)
        content.addSpacing(24)
        self.card = QFrame()
        self.card.setObjectName("card")
        inner = QHBoxLayout(self.card)
        inner.setContentsMargins(14, 13, 10, 13)
        inner.setSpacing(5)
        self.server = label("")
        self.server.setFixedWidth(32)
        inner.addWidget(self.server)
        column = QVBoxLayout()
        column.setSpacing(2)
        self.pick = button("", "profile")
        self.pick.setAccessibleName("Choose profile")
        self.pick.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.pick.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.pick.clicked.connect(self.profile_menu)
        column.addWidget(self.pick)
        self.destination = label("", "muted")
        self.destination.setContentsMargins(4, 0, 0, 5)
        self.destination.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        column.addWidget(self.destination)
        inner.addLayout(column, 1)
        self.edit = tool("Edit profile", lambda: self.editor(editing=True))
        self.add = tool("Add profile", self.editor)
        inner.addWidget(self.edit)
        inner.addWidget(self.add)
        content.addWidget(self.card)
        content.addSpacing(16)
        self.action = button("", "primary")
        self.action.setMinimumHeight(48)
        self.action.setIconSize(QSize(20, 20))
        self.action.clicked.connect(self.toggle)
        content.addWidget(self.action)
        self.import_button = button(" Import configuration", "flat")
        self.import_button.setMinimumHeight(45)
        self.import_button.clicked.connect(self.import_profile)
        content.addWidget(self.import_button)
        self.fallback = centered("Reopen FrontForti from the launcher after closing.", "muted", True)
        self.fallback.setVisible(False)
        content.addSpacing(12)
        content.addWidget(self.fallback)
        outer.addLayout(content)
        outer.addStretch(0)
        outer.addSpacing(14)
        outer.addWidget(divider())
        footer = QHBoxLayout()
        footer.setContentsMargins(23, 14, 23, 14)
        footer.addWidget(label("Appearance", "muted"))
        footer.addStretch()
        switch = QFrame()
        switch.setObjectName("switch")
        row = QHBoxLayout(switch)
        row.setContentsMargins(3, 3, 3, 3)
        row.setSpacing(2)
        self.themes = {}
        for theme in config.THEMES:
            item = button(theme, "segment")
            item.setIconSize(QSize(15, 15))
            item.setCheckable(True)
            item.clicked.connect(lambda _, name=theme: self.change_theme(name))
            self.themes[theme] = item
            row.addWidget(item)
        footer.addWidget(switch)
        outer.addLayout(footer)
        self.make_tray()
        self.shortcuts = []
        for key, callback in (("Ctrl+Q", self.quit_app), ("Ctrl+W", self.close),
                              ("Ctrl+N", self.editor), ("Ctrl+L", self.show_history)):
            shortcut = QShortcut(QKeySequence(key), self)
            shortcut.activated.connect(callback)
            self.shortcuts.append(shortcut)
        self.session.activity.connect(self.record)
        self.session.changed.connect(self.on_state)
        self.session.prompt.connect(self.ask)
        self.session.managed_review.connect(self.review_managed)
        self.session.browser.connect(self.sign_in)
        self.apply()
        self.action.setFocus()

    def apply(self):
        theme = self.settings.theme
        apply_theme(theme)
        c = PALETTES[theme]
        self.logo.setPixmap(icon("brand", c.accent).pixmap(29, 29))
        self.setWindowIcon(icon("brand", "#048977"))
        self.history.setIcon(icon("history", c.ink))
        self.more.setIcon(icon("more", c.ink))
        self.add.setIcon(icon("plus", c.ink))
        self.edit.setIcon(icon("edit", c.muted))
        self.server.setPixmap(icon("profile", c.accent).pixmap(24, 24))
        self.import_button.setIcon(icon("import", c.accent))
        self.pick.setIcon(icon("down", c.muted))
        for (name, item), glyph in zip(self.themes.items(), ("sun", "moon", "oled")):
            item.setChecked(name == theme)
            item.setIcon(icon(glyph, c.accent if name == theme else c.muted))
        self.render()

    def save(self, **changes):
        updated = replace(self.settings, **changes)
        try:
            updated.save()
        except storage.SettingsChanged:
            QMessageBox.warning(self, "Settings changed", "Quit and reopen FrontForti before saving. "
                                "Your current settings on disk have been preserved.")
            return False
        except (OSError, ValueError):
            QMessageBox.warning(self, "Could not save", "Check the permissions and space in your settings folder.")
            return False
        self.settings = updated
        return True

    def change_theme(self, name):
        self.save(theme=name)
        self.apply()

    def make_tray(self):
        self.tray = QSystemTrayIcon(self)
        menu = QMenu(self)
        self.tray_status = menu.addAction("Disconnected")
        self.tray_status.setEnabled(False)
        menu.addSeparator()
        menu.addAction("Open FrontForti", self.restore)
        self.tray_toggle = menu.addAction("Connect", self.tray_action)
        menu.addSeparator()
        self.tray_quit = menu.addAction("Quit", self.quit_app)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self.activated)
        self.tray.messageClicked.connect(self.restore)
        self.tray_menu = menu
        self.tray_watch = QTimer(self)
        self.tray_watch.setInterval(3000)
        self.tray_watch.timeout.connect(self.check_tray)
        self.tray_watch.start()

    def check_tray(self):
        available = QSystemTrayIcon.isSystemTrayAvailable()
        if available != self.tray.isVisible():
            self.tray.setVisible(available)
        self.fallback.setVisible(not available and self.can_relaunch)
        if not available and not self.can_relaunch and self.isHidden() and not self.quitting:
            self.showMinimized()

    def activated(self, reason):
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self.restore()

    def tray_action(self):
        if not self.session.active:
            self.restore()
        self.toggle()

    def restore(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()
        modal = QApplication.activeModalWidget()
        if modal:
            modal.raise_()
            modal.activateWindow()

    def closeEvent(self, event):
        event.ignore()
        if QSystemTrayIcon.isSystemTrayAvailable() or self.can_relaunch:
            self.hide()
        else:
            self.showMinimized()

    def quit_app(self):
        self.quitting = True
        if self.session.active:
            self.session.stop()
        else:
            self.tray.hide()
            QApplication.quit()

    def record(self, code):
        self.events.append((code, datetime.now().strftime("%H:%M:%S") + "   " + MESSAGES[code]))

    def on_state(self, code):
        self.temporary_result = ""
        if self.temporary and not self.session.active:
            p, self.temporary = self.temporary, None
            self.temporary_result = "One-time connection ended. " + MESSAGES[code]
            if code == "untrusted" and self.session.certificate:
                self.restore()
                self.review = CertificateDialog(self, p, self.session.certificate, temporary=True)
                self.review.finished.connect(self.review_closed)
                self.review.open()
                self.session.certificate = None
        if code == "up":
            if not self.timer.isActive():
                self.connected_since = time.monotonic()
            self.timer.start()
        else:
            self.timer.stop()
        if code != "submitting" and not self.session.pending and self.secret:
            self.secret.edit.clear()
            self.secret.done(QDialog.DialogCode.Accepted)
        if code != "browser":
            self.url = None
        self.render()
        if not self.session.active and self.quitting:
            if code in ("forced", "cleanup"):
                QMessageBox.warning(self, "Check network settings", MESSAGES[code])
            self.quit_app()
        elif (code == "untrusted" and self.isVisible() and not self.isMinimized()
              and not QApplication.activeModalWidget()):
            self.review_certificate()
        elif not self.isVisible():
            if code == "up":
                self.tray.showMessage("FrontForti", self.session.issue or "VPN connected.")
                if self.session.issue and not self.tray.isVisible():
                    self.restore()
            elif not self.session.active and code not in ("idle", "cancelled"):
                if self.tray.isVisible():
                    self.tray.showMessage("FrontForti", "VPN disconnected. Open FrontForti for details.")
                else:
                    self.restore()

    def duration(self):
        seconds = max(0, int(time.monotonic() - self.connected_since))
        elapsed = f"{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"
        self.detail.setText(self.session.issue or "Connected for " + elapsed)

    def review_certificate(self):
        s = self.session
        if (self.review or s.active or s.state != "untrusted" or not s.certificate
                or self.settings.selected != self.attempt_index or self.settings.current != s.profile):
            return
        self.review = CertificateDialog(self, s.profile, s.certificate)
        self.tray_toggle.setEnabled(False)
        self.review.finished.connect(self.review_closed)
        self.review.open()

    def review_closed(self, result):
        dialog, self.review = self.review, None
        dialog.deleteLater()
        self.tray_toggle.setEnabled(self.session.state != "stopping")
        if result != QDialog.DialogCode.Accepted or not dialog.verified.isChecked() or self.quitting:
            return
        cert, s = dialog.certificate, self.session
        try:
            if (s.active or s.state != "untrusted" or cert != s.certificate
                    or self.settings.selected != self.attempt_index or self.settings.current != s.profile
                    or self.settings.load() != self.settings):
                raise ValueError("Profile changed during certificate review.")
            profiles = self.settings.profiles.copy()
            profiles[self.attempt_index] = cert.add_to(s.profile)
        except (ValueError, OSError, RecursionError):
            QMessageBox.warning(self, "Certificate not saved", "The profile changed or cannot accept this "
                                "fingerprint. Check the saved profile before connecting again.")
            return
        if self.save(profiles=profiles):
            s.update("trust-saved")

    def render(self):
        c = PALETTES[self.settings.theme]
        p, s = self.temporary or self.settings.current, self.session
        code = s.state
        if self.temporary_result:
            heading, action, state = "Disconnected", "Connect", "idle"
            self.detail.setText(self.temporary_result)
        elif code == "up":
            heading, action, state = "Connected", "Disconnect", "up"
            if s.issue:
                heading, state = "Check VPN settings", "error"
            self.duration()
        elif s.active:
            heading, action, state = "Connecting", "Cancel", "busy"
            if code in PROMPTS or code in ("browser", "push"):
                heading = "Signing in"
            if code == "stopping":
                heading, action = "Disconnecting", "Disconnecting…"
            if code == "reconnecting":
                heading, action = "Reconnecting", "Disconnect"
            self.detail.setText(MESSAGES[code])
        elif code == "untrusted":
            heading, action, state = "Unverified certificate", "Try again", "error"
            self.detail.setText(MESSAGES[code] if s.certificate else
                                "No fingerprint was available for review. Contact your administrator.")
        elif code not in ("idle", "cancelled", "trust-saved"):
            heading, action, state = "Connection lost" if code == "lost" else "Can’t connect", "Try again", "error"
            self.detail.setText(MESSAGES[code])
        else:
            heading, action, state = "Disconnected", "Connect", "idle"
            self.detail.setText("Add a profile to connect to your VPN." if not p else
                                MESSAGES[code] if code != "idle" else "Ready to connect")
        self.headline.setText(heading)
        self.art.set_state(c, state)
        self.card.setVisible(bool(p))
        self.import_button.setVisible(not p)
        self.browser_link.setVisible(self.url is not None)
        self.review_link.setVisible(code == "untrusted" and s.certificate is not None)
        if not p:
            action = "Add profile"
        self.action.setText(" " + action)
        self.action.setIcon(icon("power" if p else "plus", c.on_button))
        self.action.setEnabled(code != "stopping")
        for item in (self.add, self.edit, self.pick):
            item.setEnabled(not s.active)
        self.profile_text()
        self.tray_status.setText(heading)
        self.tray.setToolTip("FrontForti · " + heading)
        self.tray_toggle.setText(action)
        self.tray_toggle.setEnabled(code != "stopping" and not self.review)
        self.tray_quit.setText("Disconnect and quit" if s.active else "Quit")
        badge = {"up": "#5bf598", "busy": "#f5be54", "error": "#ff7a74", "idle": "#b7c0c4"}[state]
        self.tray.setIcon(icon("brand", "#03ab92" if state == "up" else "#839797", badge))
        self.check_tray()

    def profile_text(self):
        p = self.temporary or self.settings.current
        if not p:
            return
        width = self.width() - 222
        self.pick.setText(elide(self.pick, config.title(p), width - 27).replace("&", "&&"))
        if p["auth"] == "system":
            destination = "/etc/openfortivpn/" + p["system"]
        else:
            destination = p["host"] + ":" + p["port"]
            if p.get("username"):
                destination = p["username"] + "  ·  " + destination
        self.destination.setText(elide(self.destination, destination, width))

    def resizeEvent(self, event):
        self.profile_text()

    def busy(self):
        return bool(self.session.active or self.review or self.quitting or QApplication.activeModalWidget())

    def toggle(self):
        if self.review or (not self.session.active and QApplication.activeModalWidget()):
            self.restore()
            return
        if self.session.active:
            self.session.stop()
        elif self.settings.current:
            profile = self.settings.current
            try:
                if self.settings.load() != self.settings:
                    raise storage.SettingsChanged()
            except (OSError, ValueError, RecursionError):
                QMessageBox.warning(self, "Check saved settings", "The saved profile changed or cannot "
                                    "be read safely. Quit and reopen FrontForti before connecting.")
                return
            self.connect_profile(profile)
        else:
            self.editor()

    def profile_valid(self, profile):
        if self.temporary is not None:
            return profile == self.temporary
        try:
            saved = self.settings.load()
        except (OSError, ValueError, RecursionError):
            return False
        return saved.selected == self.attempt_index and saved.current == profile

    def connect_profile(self, profile, *, once=False):
        username = None
        if profile["auth"] in ("password", "identity") and not profile.get("username"):
            username, accepted = QInputDialog.getText(
                self, "VPN username", f"Username for {profile['host']}:{profile['port']}")
            if not accepted:
                return
        if self.quitting or self.session.active:
            return
        self.attempt_index = None if once else self.settings.selected
        self.temporary = profile if once else None
        self.session.start(profile, username)

    def sign_in(self, url):
        self.url = url
        self.restore()
        self.open_browser()

    def open_browser(self):
        if self.url and not QDesktopServices.openUrl(self.url):
            QMessageBox.warning(self, "Sign-in", "Could not open your default web browser.")

    def ask(self, key):
        self.restore()
        self.secret = SecretDialog(self, self.session, key)
        self.secret.finished.connect(self.prompt_closed)
        self.secret.open()

    def review_managed(self, warnings):
        self.restore()
        p = self.session.request
        dialog = QMessageBox(self)
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setWindowTitle("Administrator configuration")
        dialog.setText(f"Connect to {p['host']}:{p['port']} using {p['system']}?")
        dialog.setInformativeText("\n\n".join(warnings))
        dialog.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        dialog.setDefaultButton(QMessageBox.StandardButton.Cancel)
        self.session.confirm_managed(dialog.exec() == QMessageBox.StandardButton.Yes)
        dialog.deleteLater()

    def prompt_closed(self, result):
        dialog, self.secret = self.secret, None
        dialog.deleteLater()
        if not result and self.session.pending:
            self.session.stop()

    def more_menu(self):
        menu = QMenu(self)
        menu.addAction("Add profile…", self.editor).setEnabled(not self.session.active)
        menu.addAction("Import configuration…", self.import_profile).setEnabled(not self.session.active)
        p = None if self.temporary else self.settings.current
        menu.addAction("Export configuration…", self.export_profile).setEnabled(bool(p and p["auth"] != "system"))
        menu.addAction("Export for administrator…", self.export_admin).setEnabled(bool(p and p["auth"] != "system"))
        menu.addSeparator()
        menu.addAction("Connection activity", self.show_history)
        menu.addAction("Hide to tray" if self.tray.isVisible() else "Run in background", self.close)
        menu.addAction("Disconnect and quit" if self.session.active else "Quit", self.quit_app)
        menu.exec(self.more.mapToGlobal(QPoint(0, self.more.height())))
        menu.deleteLater()

    def profile_menu(self):
        menu = QMenu(self)
        actions = []
        for i, p in enumerate(self.settings.profiles):
            name = config.title(p)
            if p.get("username"):
                name += "  ·  " + p["username"]
            action = menu.addAction(name.replace("&", "&&"))
            action.setCheckable(True)
            action.setChecked(i == self.settings.selected)
            actions.append(action)
        menu.addSeparator()
        add = menu.addAction("Add profile…")
        result = menu.exec(self.pick.mapToGlobal(QPoint(0, self.pick.height())))
        if result == add:
            self.editor()
        elif result in actions and self.save(selected=actions.index(result)):
            self.session.update("idle")
        menu.deleteLater()

    def editor(self, *, editing=False, initial=None, note="", review=None):
        if self.session.active:
            return
        dialog = ProfileDialog(self, self.settings.current if editing else initial, editing, note, review)
        result = dialog.exec()
        dialog.deleteLater()
        if not result:
            return
        profiles, selected = self.settings.profiles.copy(), self.settings.selected
        if result == ProfileDialog.REMOVE:
            del profiles[selected]
            selected = max(0, min(selected, len(profiles) - 1))
        elif editing:
            profiles[selected] = dialog.profile
        else:
            selected = len(profiles)
            profiles.append(dialog.profile)
        if self.save(profiles=profiles, selected=selected):
            self.session.update("idle")

    def import_profile(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import OpenFortiVPN configuration")
        if not path:
            return
        try:
            profile, skipped, review = config.review_import(storage.read_regular(path, 65536).decode())
        except (OSError, UnicodeError):
            QMessageBox.warning(self, "Import failed", "Select a readable UTF-8 configuration file.")
            return
        except ValueError as e:
            QMessageBox.warning(self, "Import failed", str(e))
            return
        self.open_import(profile, skipped, review)

    def open_import(self, profile, skipped, review, *, once=False):
        note = ("Review the gateway and settings. This profile will not be saved." if once else
                "Verify the gateway and network settings before saving.")
        if skipped:
            note += " Omitted settings include " + ", ".join(sorted(skipped)) + "."
        if once:
            dialog = ProfileDialog(self, profile, note=note, review=review, once=True)
            if dialog.exec() == QDialog.DialogCode.Accepted:
                self.connect_profile(dialog.profile, once=True)
            dialog.deleteLater()
        else:
            self.editor(initial=profile, note=note, review=review)

    def export_profile(self):
        self.save_export(config.native_config(self.settings.current), "vpn.conf")

    def export_admin(self):
        dialog = AdministratorDraft(self, self.settings.current)
        if dialog.exec() and dialog.data:
            self.save_export(dialog.data, "vpn-admin.conf")
        dialog.deleteLater()

    def save_export(self, data, filename):
        path, _ = QFileDialog.getSaveFileName(self, "Export without secrets", filename)
        if path:
            try:
                if Path(path).resolve() == self.settings.path.resolve():
                    raise ValueError()
                storage.private_write(Path(path), data)
            except (OSError, ValueError, RuntimeError):
                QMessageBox.warning(self, "Export failed", "Could not write this file.")

    def show_history(self):
        dialog = Activity(self)
        dialog.exec()
        dialog.deleteLater()
