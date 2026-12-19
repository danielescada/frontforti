"""FrontForti colors, line icons and tunnel status illustration."""

from dataclasses import dataclass

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer
from PySide6.QtGui import (QBrush, QColor, QFont, QFontMetrics, QIcon, QLinearGradient, QPainter,
                           QPainterPath, QPalette, QPen, QPixmap)
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication, QLabel, QWidget


@dataclass(frozen=True)
class Colors:
    bg: str
    panel: str
    soft: str
    line: str
    ink: str
    muted: str
    accent: str
    button: str
    hover: str
    on_button: str
    tint: str
    danger: str
    wave: str


PALETTES = {
    "Light": Colors("#f9fbfa", "#ffffff", "#edf2f1", "#d7e2df", "#102d2a", "#536c68",
                    "#007562", "#007563", "#006252", "#ffffff", "#def4ed", "#ac3530", "#28ac90"),
    "Dark": Colors("#131c20", "#1b272b", "#253337", "#334447", "#f2f8f7", "#a3b8b8",
                   "#63dfc2", "#63dfc2", "#85efd6", "#072e29", "#193d38", "#ff938e", "#43d4b0"),
    "OLED": Colors("#000000", "#000000", "#131615", "#2c3331", "#fafdfc", "#aabbaf",
                   "#56e9bd", "#56e9bd", "#8affd7", "#001e16", "#0c2c21", "#ff9690", "#4de0b3"),
}

PATHS = {
    "history": "M3 12a9 9 0 1 0 2-5.65L3 9m0-5v5h5m4-2v5l3 2",
    "more": "M4 12h.1M12 12h.1M20 12h.1",
    "plus": "M5 12h14M12 5v14",
    "edit": "M14 5l5 5M4 20l4.5-1L21 6.5 17.5 3 5 15.5z",
    "import": "M12 3v12m-5-5 5 5 5-5M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4",
    "down": "M6 9l6 6 6-6",
    "power": "M12 2v10M6 5.5a9 9 0 1 0 12 0",
    "profile": "M3 5h18v6H3zM3 14h18v6H3zM7 8h.3M7 17h.3",
    "open": "M8 10V6a4 4 0 0 1 8 0M6 10h12a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1M12 14v3",
    "closed": "M8 10V7a4 4 0 0 1 8 0v3M6 10h12a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1M12 14v3",
    "alert": "M12 7v6m0 3v.4M12 2a10 10 0 1 1 0 20 10 10 0 0 1 0-20",
    "sun": "M12 7a5 5 0 1 1 0 10 5 5 0 0 1 0-10M12 2v1m0 18v1M2 12h1m18 0h1M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1",
    "moon": "M20.8 14A9 9 0 1 1 10 3a8 8 0 0 0 10.8 11Z",
    "oled": "M12 2a10 10 0 1 1 0 20 10 10 0 0 1 0-20M12 7a5 5 0 1 1 0 10 5 5 0 0 1 0-10",
    "close": "M6 6l12 12M6 18 18 6",
}


def svg(name, color, extra=""):
    if name == "brand":
        body = (f'<path fill="{color}" fill-rule="evenodd" d="M12 1 22 5v6c0 5.3-4 9.4-10 12'
                'C6 20.4 2 16.3 2 11V5z M7 6.7h10.8L16 9.5h-6v2h5l-1.8 2.7H10v3.6l-3-2z"/>')
    else:
        stroke = 3.7 if name == "more" else 1.8
        body = (f'<path d="{PATHS[name]}" stroke="{color}" stroke-width="{stroke}"'
                ' stroke-linecap="round" stroke-linejoin="round" fill="none"/>')
    return QSvgRenderer((f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
                         + body + extra + '</svg>').encode())


def icon(name, color, badge=None):
    extra = (f'<circle cx="18.5" cy="18.5" r="4.5" stroke="#162727" stroke-width="1.5" fill="{badge}"/>'
             if badge else "")
    renderer = svg(name, color, extra)
    result = QIcon()
    for size in (16, 22, 32, 48, 64):
        pixmap = QPixmap(size, size)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        renderer.render(painter)
        painter.end()
        result.addPixmap(pixmap)
    return result


def label(text, role="", wrap=False):
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setObjectName(role)
    widget.setWordWrap(wrap)
    return widget


def apply_theme(name):
    app = QApplication.instance()
    c = PALETTES[name]
    palette = QPalette()
    for role, value in (
        ("Window", c.bg), ("WindowText", c.ink), ("Text", c.ink), ("Base", c.panel),
        ("AlternateBase", c.soft), ("Button", c.panel), ("ButtonText", c.ink),
        ("Highlight", c.button), ("HighlightedText", c.on_button), ("PlaceholderText", c.muted),
        ("ToolTipBase", c.panel), ("ToolTipText", c.ink), ("Light", c.line), ("Dark", c.line),
        ("Mid", c.line), ("Link", c.accent),
    ):
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(value))
    app.setPalette(palette)
    app.setStyleSheet(f"""
        QWidget {{ color: {c.ink}; selection-color: {c.on_button}; selection-background-color: {c.button}; }}
        QDialog, QWidget#main, QWidget#page {{ background: {c.bg}; }}
        QLabel {{ background: transparent; }}
        QLabel#brand {{ font-size: 18px; font-weight: 700; }}
        QLabel#headline {{ font-size: 27px; font-weight: 700; }}
        QLabel#title {{ font-size: 20px; font-weight: 650; }}
        QLabel#caption {{ font-weight: 600; font-size: 13px; }}
        QLabel#muted {{ color: {c.muted}; font-size: 13px; }}
        QLabel#hint {{ color: {c.muted}; }}
        QLabel#issue {{ color: {c.danger}; font-size: 13px; }}
        QWidget#divider {{ background: {c.line}; }}
        QFrame#card {{ background: {c.panel}; border: 1px solid {c.line}; border-radius: 13px; }}
        QFrame#switch {{ background: {c.soft}; border-radius: 10px; }}
        QPushButton, QToolButton {{ border: 1px solid {c.line}; background: {c.panel};
            border-radius: 9px; padding: 8px 14px; font-weight: 550; }}
        QPushButton#flat, QPushButton#tool, QPushButton#segment, QPushButton#profile,
        QPushButton#danger {{ border-color: transparent; background: transparent; padding: 7px; }}
        QPushButton#profile {{ text-align: left; font-weight: 650; font-size: 16px; padding: 6px 3px; }}
        QPushButton#segment {{ font-size: 12px; padding: 5px 10px; border-radius: 7px; color: {c.muted}; }}
        QPushButton#segment:checked {{ background: {c.panel}; color: {c.accent}; border-color: {c.line}; }}
        QPushButton#danger {{ color: {c.danger}; }}
        QPushButton#flat {{ color: {c.accent}; }}
        QPushButton:hover, QPushButton#tool:hover, QPushButton#profile:hover, QPushButton#flat:hover,
        QPushButton#segment:hover, QPushButton#danger:hover {{ background: {c.tint}; }}
        QPushButton#primary {{ color: {c.on_button}; background: {c.button}; border-color: {c.button};
            font-weight: 650; font-size: 15px; padding: 11px 20px; border-radius: 11px; }}
        QPushButton#primary:hover {{ background: {c.hover}; border-color: {c.hover}; }}
        QPushButton#primary:pressed, QPushButton:pressed {{ background: {c.tint}; color: {c.ink}; }}
        QPushButton:disabled, QPushButton#primary:disabled {{ color: {c.muted}; background: {c.soft}; border-color: transparent; }}
        QLineEdit, QComboBox, QPlainTextEdit {{ padding: 8px 10px; border: 1px solid {c.line};
            border-radius: 8px; background: {c.panel}; }}
        QLineEdit:disabled, QComboBox:disabled {{ background: {c.soft}; color: {c.muted}; }}
        QComboBox {{ padding-right: 28px; }}
        QComboBox::drop-down {{ width: 28px; border: 0; }}
        QLineEdit:focus, QComboBox:focus, QPushButton:focus, QPushButton#tool:focus, QPushButton#flat:focus,
        QPushButton#segment:focus, QPushButton#profile:focus {{ border-color: {c.accent}; }}
        QPushButton#primary:focus {{ border-color: {c.ink}; }}
        QMenu, QComboBox QAbstractItemView {{ background: {c.panel}; padding: 5px;
            border: 1px solid {c.line}; border-radius: 8px; outline: none; }}
        QMenu::item {{ padding: 7px 20px; border-radius: 5px; }}
        QMenu::item:selected {{ color: {c.ink}; background: {c.tint}; }}
        QMenu::separator {{ height: 1px; background: {c.line}; margin: 5px; }}
        QMenu::item:disabled {{ color: {c.muted}; }}
        QToolTip {{ border: 1px solid {c.line}; padding: 5px; }}
        QTabWidget::pane, QScrollArea {{ border: none; background: {c.bg}; }}
        QTabBar::tab {{ padding: 9px 12px; color: {c.muted}; border-bottom: 2px solid {c.line}; }}
        QTabBar::tab:selected {{ color: {c.accent}; border-color: {c.accent}; font-weight: 600; }}
        QCheckBox {{ spacing: 10px; padding: 4px 0; }}
        QScrollBar:vertical {{ background: transparent; width: 7px; margin: 0; }}
        QScrollBar::handle:vertical {{ background: {c.line}; border-radius: 3px; min-height: 25px; }}
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
    """)


def init_style(app):
    app.setStyle("Fusion")
    font = QFont(app.font())
    font.setFamilies(["Inter", "Noto Sans", "DejaVu Sans"])
    font.setPixelSize(max(14, QFontMetrics(app.font()).height() - 3))
    app.setFont(font)


class TunnelArt(QWidget):
    """Vector art painted at the screen's native resolution."""

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(132)
        self.setMaximumHeight(205)
        self.phase = 0
        self.timer = QTimer(self)
        self.timer.setInterval(40)
        self.timer.timeout.connect(self.step)
        self.set_state(PALETTES["Light"], "idle")

    def set_state(self, colors, state):
        self.c, self.state = colors, state
        if self.isVisible() and state == "busy":
            self.timer.start()
        else:
            self.timer.stop()
        self.update()

    def showEvent(self, event):
        if self.state == "busy":
            self.timer.start()

    def hideEvent(self, event):
        self.timer.stop()

    def step(self):
        self.phase = (self.phase + 6) % 360
        self.update()

    def paintEvent(self, event):
        c = self.c
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        p.translate(w / 2, h / 2)
        scale = min(1, h / 170)
        # Thin continuous strands curve through the lock.
        gradient = QLinearGradient(-w / 2, 0, w / 2, 0)
        for x, alpha in ((0, 30), (0.22, 100), (0.5, 40), (0.78, 100), (1, 30)):
            color = QColor(c.wave)
            color.setAlpha(alpha)
            gradient.setColorAt(x, color)
        p.setPen(QPen(QBrush(gradient), 1))
        for i in range(15):
            t = i / 14
            path = QPainterPath(QPointF(-w * .5, (-5 + 52 * t) * scale))
            path.cubicTo(-w * .32, (-119 + 108 * t) * scale, -w * .27,
                         (98 - 150 * t) * scale, 0, (-17 + 34 * t) * scale)
            path.cubicTo(w * .25, (-95 + 160 * t) * scale, w * .32,
                         (119 - 108 * t) * scale, w * .5, (5 - 52 * t) * scale)
            p.drawPath(path)
        p.scale(scale, scale)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(c.bg))
        p.drawEllipse(QPointF(), 69, 69)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor(c.line), 1))
        p.drawEllipse(QPointF(), 69, 69)
        p.setPen(QPen(QColor(c.wave), 1.2, Qt.PenStyle.DotLine))
        p.drawEllipse(QPointF(), 60, 60)
        accent = c.danger if self.state == "error" else c.accent
        if self.state == "busy":
            p.setPen(QPen(QColor(accent), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawArc(QRectF(-69, -69, 138, 138), -self.phase * 16, 100 * 16)
        p.setPen(Qt.PenStyle.NoPen)
        on = self.state == "up"
        p.setBrush(QColor(c.button if on else c.soft if self.state == "error" else c.tint))
        p.drawEllipse(QPointF(), 50, 50)
        glyph = "alert" if self.state == "error" else "closed" if on else "open"
        svg(glyph, c.on_button if on else accent).render(p, QRectF(-22, -23, 44, 44))
        p.end()
