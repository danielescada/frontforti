"""Start the unprivileged Qt application, or restore the existing instance."""

import os
import signal
import sys

from PySide6.QtCore import QCoreApplication, QTimer
from PySide6.QtDBus import QDBusConnection
from PySide6.QtWidgets import QApplication, QMessageBox

from . import __version__, commands, config
from .design import init_style
from .linux_security import protect_memory
from .storage import Settings
from .window import Window

BUS_NAME = commands.BUS_NAME


def main():
    action, value = commands.parse(sys.argv[1:])
    if os.geteuid() == 0:
        print("Run FrontForti as your desktop user.", file=sys.stderr)
        return 1
    protect_memory()
    if action == "list_profiles":
        try:
            for profile in Settings().load().profiles:
                print(config.title(profile))
        except (ValueError, OSError, RecursionError):
            return commands.result("settings")
        return 0
    if action in ("status", "disconnect"):
        app = QCoreApplication([sys.argv[0]])
        return commands.result(commands.forward(QDBusConnection.sessionBus(), action, value))
    app = QApplication([sys.argv[0]])
    app.setApplicationName("FrontForti")
    app.setApplicationVersion(__version__)
    app.setDesktopFileName(BUS_NAME)
    app.setQuitOnLastWindowClosed(False)
    bus = QDBusConnection.sessionBus()
    if bus.isConnected() and not bus.registerService(BUS_NAME):
        return commands.result(commands.forward(bus, action, value))
    init_style(app)
    try:
        settings = Settings().load()
    except (ValueError, OSError, RecursionError):
        QMessageBox.critical(None, "FrontForti", "Cannot safely read profiles.json. Check its contents "
                             "and ownership. Use mode 0600 for the file and 0700 for its folder.")
        return 1
    window = Window(settings, bus.isConnected())
    activation = commands.Activation(window)
    if bus.isConnected() and not bus.registerObject(
            "/", activation, QDBusConnection.RegisterOption.ExportAllSlots):
        return commands.result("unavailable")
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: window.quit_app())
    # Let Python dispatch process signals even when Qt has no input events.
    heartbeat = QTimer()
    heartbeat.timeout.connect(lambda: None)
    heartbeat.start(300)
    if action in ("minimized", "background"):
        window.check_tray()
        if not window.tray.isVisible() and not window.can_relaunch:
            window.showMinimized()
    else:
        window.show()
    if action != "show" and commands.result(activation.Command(action, value)):
        return 1
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
