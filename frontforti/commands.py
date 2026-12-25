"""Session commands. Never accept credentials, arbitrary flags or client arguments."""

import argparse
import sys
from pathlib import Path

from PySide6.QtCore import ClassInfo, QObject, QTimer, Slot
from PySide6.QtDBus import QDBusMessage

from . import __version__, config, storage

BUS_NAME = "io.github.frontforti.FrontForti"
STATES = {"connected", "warning", "connecting", "disconnecting", "reconnecting", "disconnected"}
ERRORS = {
    "busy": "Finish the current action or disconnect before connecting.",
    "missing": "No saved profile has that name.",
    "ambiguous": "More than one profile has that name. Rename one in FrontForti.",
    "invalid": "Invalid request or unreadable configuration file.",
    "unavailable": "Cannot reach FrontForti on the session bus.",
    "settings": "Cannot safely read profiles.json. Check ownership and permissions.",
}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes unrecognized inputs, possibly including secrets.
        self.exit(2, "Invalid command. Run frontforti --help for supported options.\n")


def parse(argv):
    parser = Parser(prog="frontforti", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"FrontForti {__version__}")
    parser.add_argument("--minimized", action="store_true", help="start in the background")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--connect", metavar="NAME", help="connect using an exact, unique profile name")
    group.add_argument("--config", metavar="FILE", help="review a configuration for one connection")
    for name, help_text in (("disconnect", "stop the current connection"),
                            ("status", "print connection state"), ("list-profiles", "list saved profile names")):
        group.add_argument("--" + name, action="store_true", help=help_text)
    opts = parser.parse_args(argv)
    if opts.minimized and (opts.config is not None or opts.disconnect or opts.status or opts.list_profiles):
        parser.error("incompatible options")
    if opts.connect is not None:
        if not opts.connect or not config.single_line(opts.connect, 253):
            parser.error("invalid profile")
        return ("background" if opts.minimized else "connect"), opts.connect
    if opts.config is not None:
        if not opts.config or not config.single_line(opts.config, 4096):
            parser.error("invalid path")
        return "config", str(Path(opts.config).absolute())
    for name in ("status", "disconnect", "list_profiles", "minimized"):
        if getattr(opts, name):
            return name, ""
    return "show", ""


def result(reply):
    if reply == "ok":
        return 0
    if reply in STATES:
        print(reply)
        return 0
    print(ERRORS.get(reply, ERRORS["unavailable"]), file=sys.stderr)
    return 1


def forward(bus, command, value):
    if not bus.isConnected():
        return "unavailable"
    if command in ("status", "disconnect"):
        owner = bus.interface().isServiceRegistered(BUS_NAME)
        if not owner.isValid():
            return "unavailable"
        if not owner.value():
            return "disconnected" if command == "status" else "ok"
    method = "Show" if command == "show" else "Command"
    request = QDBusMessage.createMethodCall(BUS_NAME, "/", BUS_NAME, method)
    if method == "Command":
        request.setArguments([command, value])
    response = bus.call(request, timeout=2500)
    if response.type() != QDBusMessage.MessageType.ReplyMessage:
        return "unavailable"
    if method == "Show":
        return "ok"
    args = response.arguments()
    return args[0] if len(args) == 1 and isinstance(args[0], str) else "unavailable"


@ClassInfo(**{"D-Bus Interface": BUS_NAME})
class Activation(QObject):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.queued = False

    @Slot()
    def Show(self):
        self.window.restore()

    @Slot(str, str, result=str)
    def Command(self, action, value):
        window = self.window
        session = window.session
        if action == "status":
            if self.queued:
                return "connecting"
            if not session.active:
                return "disconnected"
            if session.stopping:
                return "disconnecting"
            if session.connected:
                return "warning" if session.issue else "connected"
            return "reconnecting" if session.state == "reconnecting" else "connecting"
        if action == "disconnect":
            if self.queued:
                return "busy"
            if session.active:
                session.stop()
            return "ok"
        if action == "minimized":
            return "ok"
        if action not in ("connect", "background", "config"):
            return "invalid"
        if self.queued or window.busy():
            return "busy"
        if action == "config":
            if not value.startswith("/") or not config.single_line(value, 4096):
                return "invalid"
            try:
                # One immutable snapshot, read only by the desktop user.
                imported = config.review_import(storage.read_regular(value, 65536).decode())
            except (OSError, ValueError):
                return "invalid"
        else:
            matches = [i for i, profile in enumerate(window.settings.profiles) if config.title(profile) == value]
            if len(matches) != 1:
                return "ambiguous" if matches else "missing"
            index = matches[0]
            profile = window.settings.profiles[index]

        def perform():
            try:
                if window.busy():
                    return
                if action != "background":
                    window.restore()
                if action == "config":
                    window.open_import(*imported, once=True)
                elif (window.settings.profiles[index:index+1] == [profile] and
                      (window.settings.selected == index or window.save(selected=index))):
                    window.toggle()
            finally:
                self.queued = False

        # Return to the bus before displaying any modal system or VPN dialogs.
        self.queued = True
        QTimer.singleShot(0, perform)
        return "ok"
