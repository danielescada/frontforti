"""Brief manual desktop smoke check in a disposable config directory.

No VPN, network configuration or authentication is involved.
"""
import tempfile
from pathlib import Path

from PySide6.QtDBus import QDBusConnection
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from frontforti.design import init_style
from frontforti.storage import Settings
from frontforti.window import Window

app = QApplication([])
app.setQuitOnLastWindowClosed(False)
init_style(app)
with tempfile.TemporaryDirectory() as directory:
    w = Window(Settings(Path(directory) / "temp" / "settings.json"), can_relaunch=True)
    w.show()
    QTest.qWait(500)
    print("Platform", app.platformName(), "D-Bus", QDBusConnection.sessionBus().isConnected(),
          "Tray", w.tray.isVisible())
    assert w.isVisible()
    w.close()
    QTest.qWait(200)
    assert w.isHidden()
    w.tray_menu.actions()[2].trigger()
    QTest.qWait(200)
    assert w.isVisible()
    print("Hide and restore passed")
    w.tray.hide()
    w.hide()
