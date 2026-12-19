"""Start the unprivileged Qt application, or restore the existing instance."""

import os
import signal
import sys

from PySide6.QtCore import ClassInfo, QObject, QTimer, Signal, Slot
from PySide6.QtDBus import QDBusConnection, QDBusMessage
from PySide6.QtWidgets import QApplication, QMessageBox

from . import __version__
from .design import init_style
from .linux_security import protect_memory
from .storage import Settings
from .window import Window

BUS_NAME = "io.github.frontforti.FrontForti"


@ClassInfo(**{"D-Bus Interface": BUS_NAME})
class Activation(QObject):
    requested = Signal()

    @Slot()
    def Show(self):
        self.requested.emit()


def claim(bus, activation):
    if not bus.isConnected():
        return False
    if not bus.registerService(BUS_NAME):
        message = QDBusMessage.createMethodCall(BUS_NAME, "/", BUS_NAME, "Show")
        if bus.call(message, timeout=2500).type() == QDBusMessage.MessageType.ReplyMessage:
            return None
        raise RuntimeError("The existing FrontForti instance did not respond.")
    return bus.registerObject("/", activation, QDBusConnection.RegisterOption.ExportAllSlots)


def main():
    if sys.argv[1:] == ["--version"]:
        print(f"FrontForti {__version__}")
        return 0
    if os.geteuid() == 0:
        print("Run FrontForti as your desktop user.", file=sys.stderr)
        return 1
    protect_memory()
    app = QApplication([sys.argv[0]])
    app.setApplicationName("FrontForti")
    app.setApplicationVersion(__version__)
    app.setDesktopFileName(BUS_NAME)
    app.setQuitOnLastWindowClosed(False)
    activation = Activation()
    try:
        can_relaunch = claim(QDBusConnection.sessionBus(), activation)
    except RuntimeError as exc:
        QMessageBox.warning(None, "FrontForti", str(exc))
        return 1
    if can_relaunch is None:
        return 0
    init_style(app)
    try:
        settings = Settings().load()
    except (ValueError, OSError, RecursionError):
        QMessageBox.critical(None, "FrontForti", "Cannot safely read profiles.json. Check its contents "
                             "and ownership. Use mode 0600 for the file and 0700 for its folder.")
        return 1
    window = Window(settings, can_relaunch)
    activation.requested.connect(window.restore)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: window.quit_app())
    # Let Python dispatch process signals even when Qt has no input events.
    heartbeat = QTimer()
    heartbeat.timeout.connect(lambda: None)
    heartbeat.start(300)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
