"""Knowing the terminal: which one it is, which version, and what it can draw.

kitty and Ghostty set the standard: pixel pictures through the kitty
graphics protocol, 24-bit colour, and sextant art drawn by the terminal
itself. Everywhere else netzilla finds the closest it can get — another
image protocol, fewer colours, coarser block characters — by asking the
terminal directly, once, just before the interface starts, and by reading
the environment variables terminals set when it cannot ask. Every answer
can be overridden on SETTINGS, in config.toml or on the command line.

The questions, all safe to send to any modern terminal (one that doesn't
understand one simply ignores it), with DA1 last as the sentinel:

  XTVERSION      CSI > 0 q   -> DCS > | kitty(0.36.4) ST, "ghostty 1.1.3" …
  DA2            CSI > c     -> the terminal's type and version number
  kitty graphics APC G a=q   -> "OK" if the graphics protocol is understood
  feature query  APC G e=T,U=1 -> echoes U=1 when Unicode placeholders work
  cell size      CSI 16 t    -> CSI 6 ; height ; width t, in pixels
  window size    CSI 14 t / CSI 18 t -> the text area in pixels / in cells
  XTGETTCAP      DCS + q RGB;Tc;colors ST -> what its terminfo entry says
  24-bit colour  set 38;2;1;2;3, then DECRQSS m: a terminal that keeps
                 the colour as given has 24-bit colour
  iTerm2 cell    OSC 1337 ; ReportCellSize ST
  widths         a sextant and a middle dot, each followed by a cursor
                 position report: how wide the terminal draws them
  DA1            CSI c       -> every terminal answers this one, last, so its
                                reply means "nothing else is coming"

A terminal that reports Sixel but not its cell size is asked once more, for
its Sixel colour registers and graphics area (XTSMGRAPHICS).

Pixel pictures reach the screen one of four ways, best first:

  kitty         the kitty graphics protocol *with Unicode placeholders*: the
                image is drawn wherever placeholder characters appear, so it
                moves with the text (kitty 0.28+, Ghostty 1.0+, also through
                tmux with allow-passthrough on).
  iterm2        iTerm2 inline images (iTerm2, WezTerm, mlterm): a PNG drawn
                over marker cells after every frame (graphics/sixel.py).
  kitty-direct  kitty-protocol images placed at a cell (older kitty, Konsole):
                drawn beneath the text, showing through marker cells.
  sixel         Sixel (Windows Terminal 1.22+, xterm in VT340 mode, foot…).

Windows consoles have no termios: there XTVERSION, the cell size and DA1 are
asked through the console API, with the console switched to VT input.

Nothing here is required: a terminal that answers nothing is simply treated
as a capable text terminal, and every graph has a text form.
"""

from __future__ import annotations

import os
import re
import sys
import time
from dataclasses import dataclass, field, replace

# ------------------------------------------------------------------ queries
XTVERSION_Q = "\x1b[>0q"
DA2_Q = "\x1b[>c"
KITTY_Q = "\x1b_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\"
FEATURE_Q = "\x1b_Ga=q,i=32,e=T,U=1\x1b\\"
CELL_Q = "\x1b[16t"
AREA_Q = "\x1b[14t"
SIZE_Q = "\x1b[18t"
# XTGETTCAP for RGB, Tc and colors (their names in hex).
TCAP_Q = "\x1bP+q524742;5463;636f6c6f7273\x1b\\"
# Set an odd 24-bit foreground, ask for it back (DECRQSS SGR), reset.
RGB_Q = "\x1b[38;2;1;2;3m\x1bP$qm\x1b\\\x1b[m"
ITERM_CELL_Q = "\x1b]1337;ReportCellSize\x1b\\"
# A sextant and an East Asian "ambiguous" middle dot, each at the start of
# the line followed by a cursor position report; the line is wiped after.
WIDTH_CHARS = ("\U0001FB00", "·")
WIDTH_Q = "".join(f"\r{char}\x1b[6n" for char in WIDTH_CHARS) + "\r\x1b[K"
# XTSMGRAPHICS: Sixel colour registers, and the Sixel graphics area.
XTSM_Q = "\x1b[?1;1;0S\x1b[?2;1;0S"
DA1_Q = "\x1b[c"
# Inside tmux the same two graphics questions, addressed past tmux to the
# terminal outside it (ids 33 and 34, so their answers can't be confused).
TMUX_KITTY_Q = "\x1b_Gi=33,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\"
TMUX_FEATURE_Q = "\x1b_Ga=q,i=34,e=T,U=1\x1b\\"

_XTVERSION_RE = re.compile(rb"\x1bP>\|([^\x1b]*)\x1b\\")
_APC_RE = re.compile(rb"\x1b_G([^;\x1b]*);?([^\x1b]*)\x1b\\")
_CELL_RE = re.compile(rb"\x1b\[6;(\d+);(\d+)t")
_AREA_RE = re.compile(rb"\x1b\[4;(\d+);(\d+)t")
_CHARS_RE = re.compile(rb"\x1b\[8;(\d+);(\d+)t")
_DA1_RE = re.compile(rb"\x1b\[\?([\d;]*)c")
_DA2_RE = re.compile(rb"\x1b\[>([\d;]*)c")
_TCAP_RE = re.compile(rb"\x1bP([01])\+r([0-9A-Fa-f;=]*)\x1b\\")
_SGR_RE = re.compile(rb"\x1bP([01])\$r([\d:;]*)m?\x1b\\")
_ITERM_CELL_RE = re.compile(
    rb"\x1b\]1337;ReportCellSize=([\d.]+);([\d.]+)(?:;([\d.]+))?(?:\x07|\x1b\\)")
_CPR_RE = re.compile(rb"\x1b\[(\d+);(\d+)R")
_XTSM_RE = re.compile(rb"\x1b\[\?([12]);(\d+)(?:;(\d+))?(?:;(\d+))?S")

# ------------------------------------------------------------------ what each terminal has
# Image protocols, best first; what SETTINGS → Images offers.
KITTY, ITERM2, KITTY_DIRECT, SIXEL = "kitty", "iterm2", "kitty-direct", "sixel"
PROTOCOLS = (KITTY, ITERM2, KITTY_DIRECT, SIXEL)
PROTOCOL_NAMES = {
    KITTY: "kitty images (Unicode placeholders)",
    ITERM2: "iTerm2 inline images",
    KITTY_DIRECT: "kitty images placed directly",
    SIXEL: "Sixel images",
}
# Minimum versions with Unicode-placeholder support.
PLACEHOLDER_SINCE = {"kitty": (0, 28, 0), "ghostty": (1, 0, 0)}
# kitty-protocol images placed at a cell, drawn beneath the cells' own
# backgrounds (z-index below -1,073,741,824), for terminals without the
# placeholders.
KITTY_DIRECT_SINCE = {"kitty": (0, 20, 0), "konsole": (22, 4), "ghostty": ()}
# iTerm2 inline images (OSC 1337 File=…).
ITERM_SINCE = {"iterm2": (3, 0), "wezterm": (), "mlterm": (3, 8)}
# Terminals that read only so many parameters in one SGR (colour) sequence
# and drop the colours of a longer one; netzilla cuts its own to fit.
SGR_PARAMS = {"mlterm": 10}
# Terminals whose Sixel images netzilla uses on its own (Auto), once it
# knows the cell size: they erase an image cell by cell as text lands on
# it, which the overlay relies on. Any other terminal that reports Sixel
# gets them by choosing Pixel.
SIXEL_AUTO = ("windows-terminal", "wezterm", "xterm", "foot", "mlterm")
# Terminals that draw Sixel and iTerm2 images *beneath* cells with a
# background colour of their own, rather than over the text.
LAYERED = ("konsole", "vte")
SIXEL_ATTRIBUTE = 4           # "Sixel graphics" in a DA1 answer
# Windows Terminal draws Sixel in a virtual 10 x 20 cell, whatever the font.
WT_SIXEL_CELL = (10, 20)

# Colour depth: what Textual draws in.
COLOURS = ("truecolor", "256", "16")
COLOUR_NAMES = {"truecolor": "24-bit", "256": "256 colours", "16": "16 colours"}
TRUECOLOUR_TERMINALS = (
    "kitty", "ghostty", "wezterm", "iterm2", "konsole", "foot", "alacritty",
    "windows-terminal", "vscode", "rio", "contour", "warp", "tabby", "mintty",
    "st", "netzilla-window",
)

# Block characters: the DASH banner art and text graphs.
GLYPHS = ("sextant", "quadrant", "half")
GLYPH_NAMES = {"sextant": "sextants", "quadrant": "quadrants", "half": "half blocks"}
# Terminals that draw the sextants (U+1FB00-1FB3B) themselves, seamlessly,
# whatever the font — from these versions.
SEXTANTS_SINCE = {
    "kitty": (0, 20), "ghostty": (), "foot": (1, 8), "alacritty": (), "konsole": (22, 8),
    "vte": (0, 64), "wezterm": (20220101,), "windows-terminal": (), "contour": (),
    "rio": (), "vscode": (), "warp": (), "tabby": (), "netzilla-window": (),
}
# Terminals that take sextants from the font, which often lacks them (an
# empty box per cell) or draws them with gaps: quadrants are always there.
FONT_GLYPHS = ("xterm", "urxvt", "rxvt", "st", "mlterm", "apple-terminal", "iterm2",
               "mintty", "putty", "jediterm", "windows-console")
# The Linux console's font has the old PC set: half blocks, no braille.
HALF_ONLY = ("linux-console",)

PRETTY = {
    "kitty": "kitty", "ghostty": "Ghostty", "wezterm": "WezTerm",
    "iterm2": "iTerm2", "konsole": "Konsole", "vte": "VTE-based terminal",
    "foot": "foot", "alacritty": "Alacritty", "windows-terminal": "Windows Terminal",
    "apple-terminal": "Apple Terminal", "vscode": "VS Code terminal",
    "xterm": "xterm", "tmux": "tmux", "screen": "GNU screen", "rio": "Rio",
    "contour": "Contour", "mintty": "mintty", "warp": "Warp", "tabby": "Tabby",
    "urxvt": "rxvt-unicode", "rxvt": "rxvt", "st": "st", "mlterm": "mlterm",
    "putty": "PuTTY", "jediterm": "JetBrains terminal",
    "linux-console": "Linux console", "windows-console": "Windows console",
    "netzilla-window": "netzilla window", "unknown": "unknown terminal",
}
# Programs built on VTE, by the environment variable each one sets.
VTE_HOSTS = (("TILIX_ID", "Tilix"), ("GNOME_TERMINAL_SCREEN", "GNOME Terminal"),
             ("GNOME_TERMINAL_SERVICE", "GNOME Terminal"), ("TERMINATOR_UUID", "Terminator"),
             ("GUAKE_TAB_UUID", "Guake"), ("PTYXIS_VERSION", "Ptyxis"))
# Terminals asking which can print junk: no escape-string support at all.
NO_PROBE_TERMS = ("linux", "dumb", "cons25", "sun")


@dataclass(frozen=True)
class TerminalInfo:
    """Everything netzilla knows about the terminal it is running in."""

    name: str = "unknown"            # key into PRETTY
    version: str = ""
    identified_by: str = "environment"
    multiplexer: str = ""            # tmux / screen / zellij, if inside one
    multiplexer_version: str = ""
    remote: bool = False             # over SSH
    truecolor: bool = False
    probed: bool = False             # the terminal was asked directly
    kitty_graphics: bool = False     # answered the kitty graphics query
    feature_query: bool = False      # answered the e= feature query
    placeholders: bool = False       # Unicode placeholders will work
    sixel: bool = False              # reported Sixel graphics (DA1 attribute 4)
    passthrough: bool = False        # graphics must be wrapped for tmux
    cell_px: tuple[int, int] | None = None   # (width, height) of one cell
    hyperlinks: bool = False
    clipboard: bool = False
    notify: str = ""                 # "osc99" | "osc777" | "osc9" | ""
    reasons: tuple[str, ...] = field(default_factory=tuple)
    # 4.9: closer to kitty and Ghostty wherever netzilla runs.
    host_app: str = ""               # the program around VTE: Tilix, GNOME Terminal…
    da2: tuple[int, ...] = ()
    kitty_direct: bool = False       # kitty-protocol images placed at a cell
    iterm_images: bool = False       # iTerm2 inline images
    sixel_colours: int = 0           # Sixel colour registers (0: not reported)
    cell_exact: bool = False         # cell_px measured, not estimated
    cell_how: str = ""
    colours: str = ""                # "truecolor" | "256" | "16" | "" (unknown)
    colours_how: str = ""
    glyphs: str = "sextant"          # "sextant" | "quadrant" | "half"
    glyphs_how: str = ""
    braille: bool = True
    ambiguous_wide: bool = False     # draws East Asian ambiguous characters 2 wide
    windows: bool = False            # a Windows console (not WSL)

    # -------------------------------------------------------------- labels
    @property
    def label(self) -> str:
        if self.name == "vte" and self.host_app:
            return f"{self.host_app} (VTE {self.version})" if self.version else self.host_app
        base = PRETTY.get(self.name, self.name)
        return f"{base} {self.version}".strip()

    @property
    def where(self) -> str:
        """'kitty 0.36.4 · inside tmux 3.4 · over SSH'"""
        parts = [self.label]
        if self.multiplexer:
            parts.append(f"inside {self.multiplexer} {self.multiplexer_version}".strip())
        if self.remote:
            parts.append("over SSH")
        return " · ".join(parts)

    # -------------------------------------------------------------- images
    @property
    def sgr_limit(self) -> int:
        """The most parameters one SGR sequence may carry here (0: no limit)."""
        return SGR_PARAMS.get(self.name, 0)

    def image_options(self) -> tuple[str, ...]:
        """Every image protocol this terminal was found to draw, best first."""
        found = []
        if self.placeholders and self.truecolor:
            found.append(KITTY)
        if self.iterm_images:
            found.append(ITERM2)
        if self.kitty_direct:
            found.append(KITTY_DIRECT)
        if self.sixel:
            found.append(SIXEL)
        return tuple(found)

    def sixel_auto(self) -> bool:
        """Sixel images netzilla uses without being asked."""
        return (self.sixel and self.name in SIXEL_AUTO and not self.multiplexer
                and (self.cell_exact or self.name == "windows-terminal"))

    def auto_protocol(self) -> str:
        """The protocol Auto uses here; '' when Auto draws graphs as text."""
        for protocol in self.image_options():
            if protocol != SIXEL or self.sixel_auto():
                return protocol
        return ""

    def pixel_capable(self, images: str = "auto") -> bool:
        if images in PROTOCOLS:
            return True                  # chosen on SETTINGS: the user knows
        return bool(self.auto_protocol())

    def image_protocol(self, images: str = "auto") -> str:
        """How pixel graphs reach this terminal: 'kitty', 'iterm2',
        'kitty-direct' or 'sixel' — with Pixel chosen, too."""
        if images in PROTOCOLS:
            return images
        protocol = self.auto_protocol()
        if protocol:
            return protocol
        options = self.image_options()
        if options:
            return options[0]
        if self.name in SIXEL_AUTO or self.sixel:
            return SIXEL
        return KITTY

    def layered(self, protocol: str | None = None) -> bool:
        """True when images go *beneath* the text: the marker cells keep the
        terminal's default background, which is where the picture shows."""
        protocol = protocol or self.image_protocol()
        if protocol == KITTY_DIRECT:
            return True
        return protocol in (SIXEL, ITERM2) and self.name in LAYERED

    def sixel_cell(self) -> tuple[int, int] | None:
        """The cell size Sixel images must be drawn at, when it is fixed."""
        return WT_SIXEL_CELL if self.name == "windows-terminal" else None

    def graphics_mode(self, setting: str = "auto", images: str = "auto") -> str:
        """'pixel' or 'text' for a SETTINGS choice of auto / pixel / text."""
        setting = (setting or "auto").lower()
        if setting == "text":
            return "text"
        if setting == "pixel":
            return "pixel"
        return "pixel" if self.pixel_capable(images) else "text"

    def graphics_reason(self, images: str = "auto") -> str:
        """One sentence: why auto chose what it chose."""
        if images in PROTOCOLS:
            return (f"Images are set to {PROTOCOL_NAMES[images]} on SETTINGS — "
                    "graphs are drawn in pixels.")
        protocol = self.auto_protocol()
        if protocol == KITTY:
            how = " through tmux passthrough" if self.passthrough else ""
            return (f"{self.label} draws kitty-protocol images with Unicode "
                    f"placeholders{how} — graphs are drawn in pixels.")
        if protocol == ITERM2:
            return f"{self.label} draws iTerm2 inline images — graphs are drawn in pixels."
        if protocol == KITTY_DIRECT:
            note = ""
            if self.name == "kitty":
                note = (" (kitty 0.28.0 and later place them with Unicode placeholders, "
                        "which scroll more smoothly — worth an update)")
            return (f"{self.label} draws kitty-protocol images placed directly{note} — "
                    "graphs are drawn in pixels.")
        if protocol == SIXEL:
            return f"{self.label} draws Sixel images — graphs are drawn in pixels."
        if self.reasons:
            return self.reasons[0]
        return f"{self.label} has no pixel-graphics support netzilla can use."

    # -------------------------------------------------------------- colour, glyphs
    def colour_system(self, setting: str = "auto") -> str | None:
        """What Textual should draw in: 'truecolor', '256', 'standard', or
        None to leave it to Textual (the environment)."""
        setting = (setting or "auto").lower()
        if setting in COLOURS:
            return {"16": "standard"}.get(setting, setting)
        if self.colours_how == "asked it" and self.colours in ("256", "16"):
            return {"16": "standard"}.get(self.colours, self.colours)
        return None

    def glyph_tier(self, setting: str = "auto") -> str:
        setting = (setting or "auto").lower()
        return setting if setting in GLYPHS else (self.glyphs or "sextant")


# ------------------------------------------------------------------ parsing
def version_tuple(text: str) -> tuple[int, ...]:
    """'0.36.4' -> (0, 36, 4); '1.2.0-dev+abc' -> (1, 2, 0); '' -> ()."""
    numbers = re.findall(r"\d+", (text or "").split("-")[0].split("+")[0])
    return tuple(int(n) for n in numbers[:4])


def parse_xtversion(reply: str) -> tuple[str, str]:
    """('kitty', '0.36.4') from 'kitty(0.36.4)', 'ghostty 1.1.3', 'XTerm(390)'…"""
    text = reply.strip()
    match = re.match(r"^([A-Za-z][\w .+-]*?)\s*[( ]\s*v?([\d][\w.+-]*)\)?\s*$", text)
    if match:
        raw_name, version = match.group(1), match.group(2)
    else:
        raw_name, version = text, ""
    low = raw_name.lower()
    for needle, name in (
        ("kitty", "kitty"), ("ghostty", "ghostty"), ("wezterm", "wezterm"),
        ("iterm", "iterm2"), ("konsole", "konsole"), ("foot", "foot"),
        ("alacritty", "alacritty"), ("xterm", "xterm"), ("tmux", "tmux"),
        ("vte", "vte"), ("mintty", "mintty"), ("contour", "contour"),
        ("rio", "rio"), ("windows terminal", "windows-terminal"),
        ("mlterm", "mlterm"), ("rxvt", "urxvt"), ("screen", "screen"),
    ):
        if needle in low:
            if name == "vte":
                version = vte_version(version)
            return name, version
    return (low.split()[0] if low else "unknown"), version


def vte_version(raw: str) -> str:
    """VTE numbers its versions 7600 for 0.76.0 (VTE_VERSION, XTVERSION)."""
    if raw.isdigit() and len(raw) >= 3:
        return f"{int(raw) // 10000}.{int(raw) // 100 % 100}.{int(raw) % 100}"
    return raw


def _hex_text(raw: bytes) -> str:
    try:
        return bytes.fromhex(raw.decode("ascii")).decode("utf-8", "replace")
    except ValueError:
        return ""


def parse_replies(data: bytes) -> dict:
    """Pull every reply netzilla asked for out of what the terminal sent."""
    found: dict = {"xtversion": "", "kitty_ok": False, "feature": None,
                   "cell_px": None, "da1": False, "da1_params": (),
                   "passthrough_ok": False, "da2": (), "area_px": None, "chars": None,
                   "tcap": {}, "tcap_missing": (), "sgr": None, "iterm_cell": None,
                   "widths": (), "sixel_colours": 0, "sixel_area": None}
    match = _XTVERSION_RE.search(data)
    if match:
        found["xtversion"] = match.group(1).decode("utf-8", "replace")
    for keys, message in _APC_RE.findall(data):
        params = dict(
            part.split("=", 1) for part in keys.decode("ascii", "replace").split(",")
            if "=" in part
        )
        ok = message.decode("ascii", "replace").startswith("OK")
        if params.get("i") == "31" and ok:
            found["kitty_ok"] = True
        elif params.get("i") in ("32", "34"):
            found["feature"] = params
        elif params.get("i") == "33" and ok:
            found["passthrough_ok"] = True
    cell = _CELL_RE.search(data)
    if cell:
        height, width = int(cell.group(1)), int(cell.group(2))
        if width > 0 and height > 0:
            found["cell_px"] = (width, height)
    area = _AREA_RE.search(data)
    if area and int(area.group(1)) > 0 and int(area.group(2)) > 0:
        found["area_px"] = (int(area.group(2)), int(area.group(1)))
    chars = _CHARS_RE.search(data)
    if chars and int(chars.group(1)) > 0 and int(chars.group(2)) > 0:
        found["chars"] = (int(chars.group(2)), int(chars.group(1)))
    da1 = _DA1_RE.search(data)
    found["da1"] = bool(da1)
    if da1:
        found["da1_params"] = tuple(int(p) for p in da1.group(1).split(b";") if p.isdigit())
    da2 = _DA2_RE.search(data)
    if da2:
        found["da2"] = tuple(int(p) for p in da2.group(1).split(b";") if p.isdigit())
    tcap: dict[str, str] = {}
    missing: list[str] = []
    for valid, payload in _TCAP_RE.findall(data):
        for item in payload.split(b";"):
            if not item:
                continue
            key, _, value = item.partition(b"=")
            name = _hex_text(key)
            if valid == b"1" and name:
                tcap[name] = _hex_text(value)
            elif name:
                missing.append(name)
    found["tcap"], found["tcap_missing"] = tcap, tuple(missing)
    sgr = _SGR_RE.search(data)
    if sgr:
        found["sgr"] = sgr.group(2).decode("ascii") if sgr.group(1) == b"1" else ""
    iterm = _ITERM_CELL_RE.search(data)
    if iterm:
        try:
            height, width = float(iterm.group(1)), float(iterm.group(2))
            scale = float(iterm.group(3) or 1) or 1.0
            if width > 0 and height > 0:
                found["iterm_cell"] = (round(width * scale), round(height * scale))
        except ValueError:
            pass
    found["widths"] = tuple(int(col) - 1 for _row, col in _CPR_RE.findall(data))
    for item, status, first, second in _XTSM_RE.findall(data):
        if status != b"0":
            continue
        if item == b"1" and first:
            found["sixel_colours"] = int(first)
        elif item == b"2" and first and second and int(first) and int(second):
            found["sixel_area"] = (int(first), int(second))
    return found


# ------------------------------------------------------------------ probing
def wrap_tmux(sequence: str) -> str:
    """An escape sequence wrapped so tmux passes it to the outer terminal."""
    return "\x1bPtmux;" + sequence.replace("\x1b", "\x1b\x1b") + "\x1b\\"


def probe_query(in_tmux: bool = False, graphics: bool = True, windows: bool = False) -> str:
    """Everything the probe asks, in order — DA1 last, as the sentinel."""
    if windows:
        # No kitty questions: no Windows terminal has the placeholders.
        return XTVERSION_Q + CELL_Q + DA1_Q
    if in_tmux:
        return (XTVERSION_Q + wrap_tmux(TMUX_KITTY_Q) + wrap_tmux(TMUX_FEATURE_Q)
                + CELL_Q + DA1_Q)
    if graphics:
        return (XTVERSION_Q + DA2_Q + KITTY_Q + FEATURE_Q + CELL_Q + AREA_Q + SIZE_Q
                + TCAP_Q + RGB_Q + ITERM_CELL_Q + WIDTH_Q + DA1_Q)
    return XTVERSION_Q + CELL_Q + DA1_Q


def wants_xtsm(data: bytes) -> bool:
    """A terminal that reports Sixel but not its cell size: ask XTSMGRAPHICS
    for the size of its graphics area (and its colour registers)."""
    found = parse_replies(data)
    return (SIXEL_ATTRIBUTE in found["da1_params"] and not found["cell_px"]
            and not found["iterm_cell"])


# A terminal that has only just opened — netzilla started as its command,
# from a menu or a launcher — or a busy machine can be slow to say anything
# at all; once its first answer is in, the rest follow within the timeout.
FIRST_ANSWER_WAIT = 1.0


def probe(timeout: float = 0.35, in_tmux: bool = False, graphics: bool = True) -> bytes:
    """Ask the terminal who it is. Returns whatever it answered (b"" if it
    could not be asked: not a terminal, not POSIX, or nothing came back).

    Inside tmux, tmux itself answers XTVERSION and DA1 at once; the graphics
    questions go *through* tmux (wrapped for passthrough) and are answered,
    a little later, by the terminal outside — or never, when tmux doesn't
    allow passthrough. They are never sent bare there: tmux would take them
    for a window title. `graphics=False` (GNU screen, Zellij) leaves them out
    entirely, as screen would show them in its status line.
    """
    if os.name != "posix":
        return b""
    try:
        import select
        import termios
    except ImportError:          # pragma: no cover - non-POSIX
        return b""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return b""
    data = b""
    try:
        try:
            old = termios.tcgetattr(fd)
        except termios.error:
            return b""
        new = termios.tcgetattr(fd)
        new[3] &= ~(termios.ICANON | termios.ECHO)
        new[6][termios.VMIN] = 0
        new[6][termios.VTIME] = 0

        def ask(query: str, sentinels: int) -> bytes:
            got = b""
            os.write(fd, query.encode())
            deadline = time.monotonic() + max(timeout, FIRST_ANSWER_WAIT)
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                ready, _, _ = select.select([fd], [], [], left)
                if not ready:
                    break
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                if not got:
                    deadline = time.monotonic() + timeout
                got += chunk
                if len(_DA1_RE.findall(data + got)) < sentinels:
                    continue
                if in_tmux and not re.search(rb"\x1b_Gi=33[;,]", got):
                    # tmux answered for itself; the outside terminal's
                    # answers (if passthrough is on) are still on their way.
                    continue
                # Everything asked for is in, DA1 last; a straggler (the
                # feature reply from outside tmux) gets one more moment.
                more, _, _ = select.select([fd], [], [], 0.05 if in_tmux else 0.02)
                if more:
                    got += os.read(fd, 4096)
                break
            return got

        try:
            termios.tcsetattr(fd, termios.TCSANOW, new)
            data = ask(probe_query(in_tmux, graphics), 1)
            if graphics and not in_tmux and wants_xtsm(data):
                data += ask(XTSM_Q + DA1_Q, 2)
        finally:
            # Anything half-arrived is dropped here rather than typed into
            # the app as keystrokes.
            try:
                termios.tcflush(fd, termios.TCIFLUSH)
            except termios.error:
                pass
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    finally:
        os.close(fd)
    return data


class _WinConsole:
    """The Windows console, switched to VT input for the length of a probe
    so the terminal's answers arrive as characters (ctypes, kernel32)."""

    VT_INPUT = 0x0200            # ENABLE_VIRTUAL_TERMINAL_INPUT
    VT_OUTPUT = 0x0004           # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    PROCESSED_OUTPUT = 0x0001
    KEY_EVENT = 0x0001

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        class KeyEvent(ctypes.Structure):
            _fields_ = [("bKeyDown", wintypes.BOOL), ("wRepeatCount", wintypes.WORD),
                        ("wVirtualKeyCode", wintypes.WORD),
                        ("wVirtualScanCode", wintypes.WORD),
                        ("UnicodeChar", ctypes.c_uint16),
                        ("dwControlKeyState", wintypes.DWORD)]

        class Event(ctypes.Union):
            _fields_ = [("KeyEvent", KeyEvent), ("raw", ctypes.c_byte * 16)]

        class InputRecord(ctypes.Structure):
            _fields_ = [("EventType", wintypes.WORD), ("Event", Event)]

        self.ctypes, self.wintypes = ctypes, wintypes
        self.InputRecord = InputRecord
        self.kernel32 = None
        self.saved: tuple[int, int] | None = None

    def open(self) -> None:
        ctypes, wintypes = self.ctypes, self.wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel32 = kernel32
        self.hin = kernel32.GetStdHandle(-10)
        self.hout = kernel32.GetStdHandle(-11)
        modes = wintypes.DWORD(), wintypes.DWORD()
        if not (kernel32.GetConsoleMode(self.hin, ctypes.byref(modes[0]))
                and kernel32.GetConsoleMode(self.hout, ctypes.byref(modes[1]))):
            raise OSError("not a console")
        self.saved = (modes[0].value, modes[1].value)
        kernel32.SetConsoleMode(self.hin, self.VT_INPUT)
        kernel32.SetConsoleMode(self.hout, self.saved[1] | self.VT_OUTPUT
                                | self.PROCESSED_OUTPUT)

    def write(self, text: str) -> None:
        written = self.wintypes.DWORD()
        self.kernel32.WriteConsoleW(self.hout, text, len(text),
                                    self.ctypes.byref(written), None)

    def read(self, timeout: float) -> str:
        kernel32 = self.kernel32
        if kernel32.WaitForSingleObject(self.hin, max(0, int(timeout * 1000))) != 0:
            return ""
        records = (self.InputRecord * 128)()
        count = self.wintypes.DWORD()
        if not kernel32.ReadConsoleInputW(self.hin, records, 128, self.ctypes.byref(count)):
            return ""
        out = []
        for record in records[:count.value]:
            key = record.Event.KeyEvent
            if record.EventType == self.KEY_EVENT and key.bKeyDown and key.UnicodeChar:
                out.append(chr(key.UnicodeChar) * max(1, key.wRepeatCount))
        return "".join(out)

    def close(self) -> None:
        if self.kernel32 is None or self.saved is None:
            return
        try:
            self.kernel32.FlushConsoleInputBuffer(self.hin)
        finally:
            self.kernel32.SetConsoleMode(self.hin, self.saved[0])
            self.kernel32.SetConsoleMode(self.hout, self.saved[1])


def probe_windows(timeout: float = 0.35, console=None, clock=time.monotonic) -> bytes:
    """probe() for a Windows console (Windows Terminal, WezTerm, conhost):
    XTVERSION, the cell size and DA1, read back through the console API.
    b"" when there is no console to ask or nothing came back."""
    if console is None:
        if os.name != "nt":
            return b""
        try:
            console = _WinConsole()
        except Exception:
            return b""
    try:
        console.open()
    except Exception:
        return b""
    data = ""
    try:
        console.write(probe_query(windows=True))
        deadline = clock() + timeout
        while True:
            left = deadline - clock()
            if left <= 0:
                break
            chunk = console.read(left)
            if not chunk:
                continue
            data += chunk
            if _DA1_RE.search(data.encode("utf-8", "replace")):
                data += console.read(0.02)      # a straggler, if any
                break
    except Exception:
        pass
    finally:
        try:
            console.close()
        except Exception:
            pass
    return data.encode("utf-8", "replace")


def tmux_client_info(timeout: float = 1.0) -> dict:
    """What tmux knows about the terminal the user is attached from — more
    reliable than environment variables, which a tmux server keeps from
    whichever terminal started it: {"termtype": "kitty(0.36.4)" (tmux 3.3+,
    tmux's own XTVERSION answer), "termname": "xterm-kitty", "features":
    "256,RGB,clipboard,…"}. Empty if tmux can't be asked."""
    import subprocess

    fmt = "#{client_termtype}\t#{client_termname}\t#{client_termfeatures}"
    try:
        done = subprocess.run(["tmux", "display-message", "-p", fmt],
                              capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return {}
    if done.returncode != 0:
        return {}
    termtype, termname, features = (done.stdout.rstrip("\n").split("\t") + ["", "", ""])[:3]
    if not (termtype or termname):
        return {}
    return {"termtype": termtype, "termname": termname, "features": features}


def cell_size_from_ioctl(fd: int | None = None) -> tuple[int, int] | None:
    """(width, height) of one cell in pixels from TIOCGWINSZ, if reported."""
    try:
        import fcntl
        import struct
        import termios
    except ImportError:          # pragma: no cover - non-POSIX
        return None
    if fd is None:
        try:
            fd = sys.__stdout__.fileno()
        except (AttributeError, ValueError, OSError):
            return None
    try:
        packed = fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8)
        rows, cols, xpix, ypix = struct.unpack("HHHH", packed)
    except OSError:
        return None
    if rows and cols and xpix and ypix:
        return max(1, xpix // cols), max(1, ypix // rows)
    return None


def _terminal_chars() -> tuple[int, int] | None:
    """(columns, rows) of the terminal, if stdout is one."""
    try:
        size = os.get_terminal_size(sys.__stdout__.fileno())
    except (AttributeError, ValueError, OSError):
        return None
    return (size.columns, size.lines) if size.columns and size.lines else None


# ------------------------------------------------------------------ detection
def _from_env(env, windows: bool = False) -> tuple[str, str]:
    term = env.get("TERM", "")
    program = env.get("TERM_PROGRAM", "")
    program_version = env.get("TERM_PROGRAM_VERSION", "")
    low_program = program.lower()
    if env.get("KITTY_WINDOW_ID") or term == "xterm-kitty":
        return "kitty", ""
    if low_program == "ghostty" or term == "xterm-ghostty" or env.get("GHOSTTY_RESOURCES_DIR"):
        return "ghostty", program_version if low_program == "ghostty" else ""
    if low_program == "wezterm" or env.get("WEZTERM_EXECUTABLE") or term == "wezterm":
        return "wezterm", program_version
    if low_program == "iterm.app" or env.get("ITERM_SESSION_ID"):
        return "iterm2", program_version
    if env.get("LC_TERMINAL", "").lower() == "iterm2":       # kept over SSH
        return "iterm2", env.get("LC_TERMINAL_VERSION", "")
    if low_program == "apple_terminal":
        return "apple-terminal", program_version
    if low_program == "vscode":
        return "vscode", program_version
    if low_program == "warpterminal":
        return "warp", program_version
    if low_program == "tabby":
        return "tabby", program_version
    if low_program == "mintty" or term == "mintty":
        return "mintty", program_version if low_program == "mintty" else ""
    if low_program == "rio" or term == "rio":
        return "rio", program_version
    if env.get("KONSOLE_VERSION"):
        raw = env["KONSOLE_VERSION"]        # 230804 -> 23.08.04
        pretty = f"{raw[:2]}.{raw[2:4]}.{raw[4:]}" if raw.isdigit() and len(raw) == 6 else raw
        return "konsole", pretty
    if env.get("WT_SESSION"):
        return "windows-terminal", ""
    if env.get("ALACRITTY_SOCKET") or env.get("ALACRITTY_WINDOW_ID") or term == "alacritty":
        return "alacritty", ""
    if term.startswith("foot"):
        return "foot", ""
    if term.startswith("contour"):
        return "contour", ""
    if env.get("VTE_VERSION"):
        return "vte", vte_version(env["VTE_VERSION"])
    if env.get("MLTERM") or term.startswith("mlterm"):
        return "mlterm", env.get("MLTERM", "")
    if env.get("TERMINAL_EMULATOR", "").lower().startswith("jetbrains"):
        return "jediterm", ""
    if env.get("XTERM_VERSION"):
        return "xterm", re.sub(r"\D", "", env["XTERM_VERSION"]) or ""
    if term.startswith("rxvt-unicode"):
        return "urxvt", ""
    if term.startswith("rxvt"):
        return "rxvt", ""
    if term == "st" or term.startswith("st-"):
        return "st", ""
    if term.startswith("putty"):
        return "putty", ""
    if term == "linux":
        return "linux-console", ""
    if term.startswith("xterm"):
        return "xterm", ""
    if windows and not term:
        return "windows-console", ""
    return "unknown", ""


def _from_da2(params: tuple[int, ...]) -> tuple[str, str]:
    """A name from the DA2 answer of terminals that don't answer XTVERSION:
    (type, version, …): 85 rxvt-unicode, 24 mlterm, 77 mintty, 41 xterm,
    61 or 65 with a VTE version."""
    if len(params) < 2:
        return "unknown", ""
    kind, number = params[0], params[1]
    if kind == 85:
        return "urxvt", ""
    if kind == 24:
        return "mlterm", ""
    if kind == 77:
        return "mintty", ""
    if kind == 41:
        return "xterm", str(number)
    if kind in (61, 65) and number >= 3000:
        return "vte", vte_version(str(number))
    return "unknown", ""


def _host_app(env) -> str:
    for variable, name in VTE_HOSTS:
        if env.get(variable):
            return name
    return ""


def _cell_size(found: dict, cell_px, chars, name: str):
    """(cell, exact, how): the cell size from the best source there is."""
    if found.get("cell_px"):
        return found["cell_px"], True, "the terminal (CSI 16 t)"
    if found.get("iterm_cell"):
        return found["iterm_cell"], True, "the terminal (ReportCellSize)"
    if cell_px:
        return tuple(cell_px), True, "the tty (TIOCGWINSZ)"
    cols_rows = found.get("chars") or chars
    if found.get("sixel_area") and cols_rows and name == "xterm":
        (width, height), (cols, rows) = found["sixel_area"], cols_rows
        if cols and rows and width >= cols and height >= rows:
            return (width // cols, height // rows), True, "the terminal (XTSMGRAPHICS)"
    if found.get("area_px") and cols_rows:
        (width, height), (cols, rows) = found["area_px"], cols_rows
        if cols and rows and width >= cols and height >= rows:
            return (width // cols, height // rows), False, "the window size (estimated)"
    return None, False, ""


def _colours(name: str, version: tuple, env, found: dict, tmux_rgb, windows: bool):
    """(depth, how): 'truecolor', '256' or '16' — and how it is known."""
    colorterm = env.get("COLORTERM", "").lower()
    if colorterm in ("truecolor", "24bit"):
        return "truecolor", "COLORTERM"
    if tmux_rgb is not None:
        # tmux re-encodes colours for the outside terminal: 24-bit colour
        # survives only when tmux knows that terminal has it (RGB).
        return ("truecolor" if tmux_rgb else "256"), "tmux"
    sgr = found.get("sgr")
    if sgr:
        if re.search(r"38[:;]2[:;](?:\d*[:;])?1[:;]2[:;]3", sgr):
            return "truecolor", "asked it"
        if re.search(r"38[:;]5[:;]", sgr):
            return "256", "asked it"
    tcap = found.get("tcap") or {}
    if "RGB" in tcap or "Tc" in tcap:
        return "truecolor", "asked it"
    if name in TRUECOLOUR_TERMINALS or (name == "vte" and version >= (0, 36)):
        return "truecolor", "known terminal"
    if name == "apple-terminal":
        return "256", "known terminal"
    if windows and name in ("windows-console", "unknown"):
        return "truecolor", "known terminal"
    colours = tcap.get("colors", "")
    if colours.isdigit():
        count = int(colours)
        if count >= 256:
            return "256", "asked it"
        if count >= 8:
            return "16", "asked it"
    term = env.get("TERM", "").lower()
    if term == "linux":
        return "16", "TERM"
    if "256col" in term:
        return "256", "TERM"
    if term:
        return "16", "TERM"
    return "", ""


def _glyphs(name: str, version: tuple, widths: tuple[int, ...]):
    """(tier, how, braille): which block characters draw cleanly here."""
    if name in HALF_ONLY:
        return "half", "the Linux console's font has half blocks but no sextants", False
    if widths and widths[0] not in (1,):
        return "quadrant", "it draws sextants two cells wide", True
    if name in SEXTANTS_SINCE:
        minimum = SEXTANTS_SINCE[name]
        if version and minimum and version < minimum:
            return ("quadrant", f"{PRETTY.get(name, name)} draws its own sextants from "
                    f"{'.'.join(map(str, minimum))}", True)
        return "sextant", "it draws them itself", True
    if name in FONT_GLYPHS:
        return ("quadrant", f"{PRETTY.get(name, name)} takes sextants from the font, "
                "which often lacks them — choose Sextants on SETTINGS if yours has them",
                True)
    return "sextant", "", True


def detect(env=None, replies: bytes | None = None,
           cell_px: tuple[int, int] | None = None,
           tmux: dict | None = None,
           chars: tuple[int, int] | None = None,
           windows: bool | None = None) -> TerminalInfo:
    """Combine the environment, the terminal's own replies and (inside tmux)
    what tmux says about the terminal outside it."""
    env = os.environ if env is None else env
    windows = (os.name == "nt") if windows is None else windows
    multiplexer, mux_version = "", ""
    if env.get("TMUX"):
        multiplexer = "tmux"
        if env.get("TERM_PROGRAM", "").lower() == "tmux":
            mux_version = env.get("TERM_PROGRAM_VERSION", "")
    elif env.get("ZELLIJ"):
        multiplexer = "zellij"
    elif env.get("STY"):
        multiplexer = "screen"
    remote = bool(env.get("SSH_CONNECTION") or env.get("SSH_TTY") or env.get("SSH_CLIENT"))

    name, version = _from_env(env, windows)
    identified_by = "environment"
    found = parse_replies(replies) if replies else {}
    probed = bool(replies)
    if found.get("xtversion"):
        xt_name, xt_version = parse_xtversion(found["xtversion"])
        if xt_name == "tmux":
            multiplexer, mux_version = "tmux", xt_version or mux_version
        elif xt_name != "unknown":
            name, version = xt_name, xt_version or version
            identified_by = "XTVERSION reply"
    elif found.get("da2") and not multiplexer:
        da2_name, da2_version = _from_da2(found["da2"])
        if da2_name != "unknown" and (name == "unknown" or name == da2_name
                                      or (name == "xterm" and da2_name != "xterm")):
            name, version = da2_name, da2_version or version
            identified_by = "DA2 reply"
    # Inside tmux the environment can describe whichever terminal started
    # the tmux server, not the one attached now; tmux itself knows better.
    tmux_known = False
    tmux_rgb: bool | None = None
    if multiplexer == "tmux":
        if tmux:
            # client_termtype is the outside terminal's own XTVERSION answer
            # (tmux 3.3+); client_termname is its $TERM.
            t_name, t_version = ("unknown", "")
            if tmux.get("termtype"):
                t_name, t_version = parse_xtversion(tmux["termtype"])
            if t_name == "unknown" and tmux.get("termname"):
                t_name, t_version = _from_env({"TERM": tmux["termname"]})
            if t_name not in ("unknown", "tmux"):
                name, version = t_name, t_version
                identified_by = "tmux (the terminal it is attached to)"
                tmux_known = True
            features = [f.strip() for f in (tmux.get("features") or "").split(",")]
            if any(features):
                tmux_rgb = "RGB" in features
    host_app = _host_app(env) if name == "vte" else ""
    vt = version_tuple(version)

    colours, colours_how = _colours(name, vt, env, found, tmux_rgb, windows)
    truecolor = colours == "truecolor"

    kitty_ok = bool(found.get("kitty_ok"))
    passthrough_ok = bool(found.get("passthrough_ok"))
    feature = found.get("feature")
    feature_query = feature is not None and "e" in feature
    reasons: list[str] = []
    pretty = host_app or PRETTY.get(name, name)

    placeholders = False
    passthrough = False
    if feature_query:
        placeholders = feature.get("U") == "1"
        if not placeholders:
            reasons.append(f"{pretty} reports no Unicode-placeholder support for images.")
    elif name in PLACEHOLDER_SINCE:
        minimum = PLACEHOLDER_SINCE[name]
        new_enough = not vt or vt >= minimum
        answered = kitty_ok or passthrough_ok or not probed
        placeholders = new_enough and answered
        if not new_enough:
            reasons.append(
                f"{PRETTY[name]} {version} predates Unicode-placeholder images "
                f"(added in {'.'.join(map(str, minimum))}) — update it for pixel graphs.")
        elif not answered:
            reasons.append(f"{PRETTY[name]} did not answer the graphics query.")
    else:
        if kitty_ok:
            reasons.append(f"{pretty} speaks the kitty graphics protocol but not the "
                           "Unicode-placeholder part pixel graphs need.")
        else:
            reasons.append(f"{pretty} draws no pixel images netzilla can use — graphs "
                           "are drawn with text.")

    if multiplexer == "tmux":
        # Every graphics command has to be wrapped for tmux to forward it.
        passthrough = True
        if not passthrough_ok:
            if placeholders or name in PLACEHOLDER_SINCE or feature_query:
                reasons.insert(0, "Inside tmux, graphics need `set -g allow-passthrough "
                                  "on` in tmux.conf (tmux 3.3+) — text graphs until then.")
            placeholders = False
        elif feature_query:
            pass                  # the terminal outside tmux answered for itself
        elif tmux_known and name in PLACEHOLDER_SINCE:
            placeholders = not vt or vt >= PLACEHOLDER_SINCE[name]
        else:
            placeholders = False
            reasons.insert(0, "Inside tmux the outer terminal could not be identified "
                              "— choose Pixel on SETTINGS if it is kitty or Ghostty.")
        if placeholders and not truecolor:
            placeholders = False
            reasons.insert(0, "tmux is not passing 24-bit colour, which pixel graphs "
                              "need — add  set -as terminal-features ',*:RGB'  to "
                              "tmux.conf.")
    elif multiplexer in ("screen", "zellij"):
        if placeholders or name in PLACEHOLDER_SINCE:
            reasons.insert(0, f"{multiplexer} does not pass image commands through "
                              "— text graphs.")
        placeholders = False

    # Images without placeholders: never through a multiplexer, which
    # answers for itself and would have to pass every image on.
    no_color = env.get("NO_COLOR") is not None
    direct = not multiplexer and not no_color
    kitty_direct = False
    if direct and not placeholders and name in KITTY_DIRECT_SINCE:
        minimum = KITTY_DIRECT_SINCE[name]
        kitty_direct = (not vt or not minimum or vt >= minimum) and (kitty_ok or not probed)
    iterm_images = (direct and name in ITERM_SINCE
                    and (not vt or not ITERM_SINCE[name] or vt >= ITERM_SINCE[name])
                    and not (windows and name == "wezterm"))
    # Sixel: the terminal says so in its DA1 answer.
    sixel = SIXEL_ATTRIBUTE in (found.get("da1_params") or ()) and not multiplexer

    cell, cell_exact, cell_how = _cell_size(found, cell_px, found.get("chars") or chars, name)
    if name == "windows-terminal" and not cell:
        cell_how = "Windows Terminal (Sixel cells are 10 × 20)"
    known_cell = cell_exact or name == "windows-terminal"
    if placeholders or iterm_images or kitty_direct:
        pass
    elif name in SIXEL_AUTO and not multiplexer:
        if sixel and known_cell:
            reasons = []
        elif sixel:
            reasons.insert(0, f"{pretty} did not report its cell size, which Sixel "
                              "images are drawn to — choose Pixel on SETTINGS to try "
                              "them anyway.")
        elif name in ("windows-terminal", "wezterm") and probed and found.get("da1"):
            reasons.insert(0, (
                "This Windows Terminal draws no Sixel images yet — version 1.22 and "
                "later do: update it from the Microsoft Store (or winget upgrade "
                "Microsoft.WindowsTerminal) for pixel graphs."
                if name == "windows-terminal" else
                f"{pretty} did not report Sixel support — text graphs."))
        elif name in ("windows-terminal", "wezterm") and not probed:
            reasons.insert(0, f"{pretty} did not answer the terminal query, so netzilla "
                              "can't tell whether it draws Sixel images — choose Pixel on "
                              "SETTINGS if it does (Windows Terminal 1.22 and later).")
    elif sixel and name in LAYERED:
        reasons.insert(0, f"{pretty} draws Sixel images beneath the text — choose Pixel "
                          "on SETTINGS to try them.")
    elif sixel:
        reasons.insert(0, f"{pretty} can draw Sixel images — choose Pixel on SETTINGS "
                          "to have graphs drawn with them (netzilla switches them on by "
                          "itself where it knows they work well).")

    if no_color and (placeholders or sixel):
        # Textual turns every colour grey under NO_COLOR, image ids included.
        placeholders = sixel = False
        reasons.insert(0, "NO_COLOR is set, and pixel graphs need colour — text graphs.")

    widths = tuple(found.get("widths") or ())
    glyphs, glyphs_how, braille = _glyphs(name, vt, widths)
    ambiguous_wide = len(widths) > 1 and widths[1] == 2

    hyperlinks = name in ("kitty", "ghostty", "wezterm", "iterm2", "foot", "konsole",
                          "windows-terminal", "alacritty", "vscode", "contour", "rio") \
        or (name == "vte" and vt >= (0, 50))
    clipboard = name in ("kitty", "ghostty", "wezterm", "iterm2", "foot", "alacritty",
                         "windows-terminal", "contour", "rio", "mintty") \
        or multiplexer == "tmux"
    notify = {"kitty": "osc99", "ghostty": "osc777", "foot": "osc777",
              "wezterm": "osc777", "iterm2": "osc9", "konsole": "",
              "rio": "osc9"}.get(name, "")

    return TerminalInfo(
        name=name, version=version, identified_by=identified_by,
        multiplexer=multiplexer, multiplexer_version=mux_version, remote=remote,
        truecolor=truecolor, probed=probed, kitty_graphics=kitty_ok or passthrough_ok,
        feature_query=feature_query, placeholders=placeholders, sixel=sixel,
        passthrough=passthrough, cell_px=cell,
        hyperlinks=hyperlinks, clipboard=clipboard, notify=notify,
        reasons=tuple(reasons), host_app=host_app, da2=tuple(found.get("da2") or ()),
        kitty_direct=kitty_direct, iterm_images=iterm_images,
        sixel_colours=int(found.get("sixel_colours") or 0),
        cell_exact=cell_exact, cell_how=cell_how, colours=colours,
        colours_how=colours_how, glyphs=glyphs, glyphs_how=glyphs_how, braille=braille,
        ambiguous_wide=ambiguous_wide, windows=windows,
    )


# ------------------------------------------------------------------ the one instance
_CURRENT = TerminalInfo()


def current() -> TerminalInfo:
    return _CURRENT


def set_current(info: TerminalInfo) -> None:
    global _CURRENT
    _CURRENT = info


def should_probe(env=None) -> bool:
    """Whether asking the terminal is safe: not on a console (the Linux
    virtual console prints escape strings it doesn't know as text), and
    not when NETZILLA_NO_PROBE is set."""
    env = os.environ if env is None else env
    if env.get("NETZILLA_NO_PROBE", "") not in ("", "0"):
        return False
    return env.get("TERM", "").lower() not in NO_PROBE_TERMS


def startup(allow_probe: bool = True) -> TerminalInfo:
    """Detect once, before the interface takes the screen; cached for the run."""
    env = os.environ
    replies = b""
    in_tmux = bool(env.get("TMUX"))
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if allow_probe and interactive and should_probe(env):
        remote = bool(env.get("SSH_CONNECTION") or env.get("SSH_TTY"))
        if os.name == "nt":
            replies = probe_windows(timeout=0.35)
        else:
            replies = probe(timeout=1.2 if remote else 0.35, in_tmux=in_tmux,
                            graphics=not (env.get("STY") or env.get("ZELLIJ")))
    tmux = tmux_client_info() if in_tmux else None
    info = detect(env, replies, cell_size_from_ioctl(), tmux=tmux,
                  chars=_terminal_chars() if interactive else None)
    use_truecolour(info, env)
    set_current(info)
    return info


def use_truecolour(info: TerminalInfo, env=None) -> None:
    """Tell Textual about 24-bit colour when the terminal has it but
    $COLORTERM doesn't say so — usual over SSH, which doesn't pass
    COLORTERM on. Without it Textual draws in 256 (or 16) colours: duller
    themes, and pixel graphs whose image ids no longer match."""
    env = os.environ if env is None else env
    if (info.truecolor and env.get("NO_COLOR") is None
            and env.get("COLORTERM", "").lower() not in ("truecolor", "24bit")):
        env["COLORTERM"] = "truecolor"


def with_cell_px(info: TerminalInfo, cell_px: tuple[int, int] | None) -> TerminalInfo:
    return replace(info, cell_px=cell_px, cell_exact=True) if cell_px else info


def window_info(cell_px: tuple[int, int] | None) -> TerminalInfo:
    """netzilla's own window (window/): it draws the kitty graphics protocol
    with Unicode placeholders, 24-bit colour, OSC 8 links (Ctrl+click), the
    OSC 52 clipboard and OSC 777 notifications, at a cell size it knows."""
    from . import __version__

    return TerminalInfo(
        name="netzilla-window", version=__version__, identified_by="its own window",
        truecolor=True, probed=False, kitty_graphics=True, feature_query=True,
        placeholders=True, sixel=False, cell_px=cell_px, hyperlinks=True,
        clipboard=True, notify="osc777", cell_exact=bool(cell_px),
        cell_how="its own window" if cell_px else "", colours="truecolor",
        colours_how="its own window", glyphs="sextant", glyphs_how="it draws them itself",
    )


__all__ = ["TerminalInfo", "detect", "probe", "probe_windows", "startup", "current",
           "set_current", "parse_xtversion", "parse_replies", "version_tuple", "wrap_tmux",
           "cell_size_from_ioctl", "with_cell_px", "window_info", "tmux_client_info",
           "probe_query", "should_probe", "vte_version", "FIRST_ANSWER_WAIT",
           "use_truecolour", "PRETTY", "SIXEL_AUTO", "PROTOCOLS", "PROTOCOL_NAMES", "SGR_PARAMS",
           "COLOURS", "COLOUR_NAMES", "GLYPHS", "GLYPH_NAMES",
           "KITTY", "ITERM2", "KITTY_DIRECT", "SIXEL"]
