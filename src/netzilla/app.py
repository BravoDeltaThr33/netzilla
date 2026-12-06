"""The netzilla application shell: tab bar, themes, key bindings, lifecycle."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from textual.app import App, ComposeResult, SystemCommand
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Footer, Header, TabbedContent, TabPane

from . import __version__, termcaps
from .config import COLOUR_MODES, GLYPH_MODES, GRAPHICS_MODES, IMAGE_MODES, Config
from .services import Services
from .themes import DEFAULT_THEME, PALETTES, THEME_NAMES, build_textual_themes, get_palette

from .screens.bgp_asn import BGPPane
from .screens.capture import CapturePane
from .screens.config_review import ConfigPane
from .screens.credits_view import CreditsScreen
from .screens.creds import CredsPane
from .screens.dashboard import DashboardPane
from .screens.diagnostics import DiagnosticsPane
from .screens.discovery import DiscoveryPane
from .screens.dns_whois import DNSWhoisPane
from .screens.flows import FlowPane
from .screens.interfaces import InterfacesPane
from .screens.ip_lookup import IPLookupPane
from .screens.lan import LANPane
from .screens.lifecycle import LifecyclePane
from .screens.mac_lookup import MACPane
from .screens.service_status import ServiceStatusPane
from .screens.settings import SettingsPane
from .screens.speedtest_pane import SpeedTestPane
from .screens.ssl_tls import SSLTLSPane
from .screens.subnet_calc import SubnetPane
from .screens.threat_intel import ThreatIntelPane
from .screens.wifi import WifiPane


TABS = [
    ("dashboard", "DASH", DashboardPane),
    ("ip", "IP LOOKUP", IPLookupPane),
    ("subnet", "SUBNET", SubnetPane),
    ("dns", "DNS/WHOIS", DNSWhoisPane),
    ("tls", "SSL/TLS", SSLTLSPane),
    ("bgp", "BGP/ASN", BGPPane),
    ("threat", "THREAT", ThreatIntelPane),
    ("discovery", "DISCOVERY", DiscoveryPane),
    ("lan", "LAN", LANPane),
    ("int", "INT", InterfacesPane),
    ("wifi", "WIFI", WifiPane),
    ("capture", "CAPTURE", CapturePane),
    ("flow", "FLOW", FlowPane),
    ("mac", "MAC", MACPane),
    ("lifecycle", "LIFECYCLE", LifecyclePane),
    ("status", "STATUS", ServiceStatusPane),
    ("speed", "SPEED", SpeedTestPane),
    ("diag", "DIAG", DiagnosticsPane),
    ("config", "CONFIG", ConfigPane),
    ("creds", "CREDS", CredsPane),
    ("settings", "SETTINGS", SettingsPane),
]
TAB_CLASSES = {tab_id: pane_class for tab_id, _label, pane_class in TABS}


def resolve_tab(name: str | None) -> str | None:
    """A tab id from what someone typed: the id or the label, any case,
    with or without punctuation — 'wifi', 'WIFI', 'Wi-Fi', 'dns/whois',
    'DNS', 'ip lookup'. None when nothing matches."""
    if not name:
        return None

    def norm(text: str) -> str:
        return "".join(ch for ch in text.lower() if ch.isalnum())

    wanted = norm(name)
    if not wanted:
        return None
    for tab_id, label, _cls in TABS:
        if wanted in (norm(tab_id), norm(label)):
            return tab_id
    # A unique prefix of an id or a label: 'dash', 'life', 'thr'.
    hits = {tab_id for tab_id, label, _cls in TABS
            if norm(tab_id).startswith(wanted) or norm(label).startswith(wanted)}
    return hits.pop() if len(hits) == 1 else None


class NetzillaApp(App):
    """Tabbed TUI aggregating free network-administration data sources."""

    CSS_PATH = "netzilla.tcss"
    TITLE = "netzilla"
    SUB_TITLE = f"v{__version__}"

    # Letter keys are bound in both cases, so Q and T work as documented
    # whether or not Shift (or Caps Lock) is down. A letter typed into a text
    # box is just a letter, so each also has a Ctrl form that works anywhere:
    # Ctrl+Q (Textual's own, always on) and Ctrl+T.
    BINDINGS = [
        Binding("q,Q", "quit", "Quit", key_display="Q"),
        Binding("ctrl+c", "quit", "Quit", show=False),
        Binding("t,T", "cycle_theme", "Theme", key_display="T"),
        Binding("ctrl+t", "cycle_theme", "Theme", show=False),
        Binding("f1", "show_tab('dashboard')", "Dash", show=False),
        Binding("f2", "show_tab('settings')", "Settings", show=False),
        Binding("f3", "toggle_controls", "Hide/show controls", key_display="F3"),
        Binding("f4", "copy_output", "Copy output", key_display="F4"),
        Binding("ctrl+r", "clear_cache", "Clear cache"),
    ]

    def __init__(
        self,
        config_path: str | Path | None = None,
        theme_name: str | None = None,
        offline: bool = False,
        start_tab: str | None = None,
        graphics: str | None = None,
        images: str | None = None,
        colours: str | None = None,
        glyphs: str | None = None,
        work_mode: bool = False,
    ) -> None:
        config = Config.load(config_path)
        terminal = termcaps.current()
        # --images, --colours, --glyphs (like --graphics) win for this run
        # without being saved.
        self._overrides = {
            key: value for key, value, allowed in (
                ("images", _option(images), IMAGE_MODES),
                ("colours", _option(colours), COLOUR_MODES),
                ("glyphs", _option(glyphs), GLYPH_MODES))
            if value in allowed
        }
        # Textual picks its colours when the app is made: tell it what this
        # terminal really has (or what was chosen) first.
        system = terminal.colour_system(self._overrides.get("colours", config.colours))
        with _colour_system(system):
            super().__init__()
        self.config_obj = config
        if theme_name:
            self.config_obj.theme = theme_name.strip().lower()
        # Normalise before anything reads it (a hand-edited config may hold junk).
        if self.config_obj.theme not in PALETTES:
            self.config_obj.theme = DEFAULT_THEME
        # --graphics on the command line wins for this run without being saved.
        self._graphics_override = (graphics or "").strip().lower() or None
        if self._graphics_override not in (None, *GRAPHICS_MODES):
            self._graphics_override = None
        # --work-mode turns work mode on for this run without saving it.
        self.services = Services(self.config_obj, offline=offline, work_mode=work_mode)
        self._show_work_mode()
        self._palette = get_palette(self.config_obj.theme)
        self._start_tab = resolve_tab(start_tab) or "dashboard"
        self.terminal = terminal
        self._pixels_ready = False
        self._cell_px: tuple[int, int] | None = None
        self._keep_markers = False          # layered images: markers keep the default bg
        self._kept_filters: dict = {}
        self._glyph_filter = None
        self._glyph_filter_for = None

    @property
    def palette(self):
        """Active colour palette, used when building Rich renderables."""
        return self._palette

    # ------------------------------------------------------------- layout
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        # Only the opening tab is built now; every other tab is built the
        # first time it is opened — a much faster start, and no tab's
        # interface probing runs until you look at that tab.
        with TabbedContent(initial=self._start_tab, id="tabs"):
            for tab_id, label, pane_class in TABS:
                with TabPane(label, id=tab_id):
                    if tab_id == self._start_tab:
                        yield pane_class()
        yield Footer()

    def on_mount(self) -> None:
        for theme in build_textual_themes():
            try:
                self.register_theme(theme)
            except Exception:
                pass
        # Graphics first: the tab that opens first is already built, and
        # apply_theme redraws it — SETTINGS opened with --tab settings said
        # "graphs drawn as TEXT" in kitty when they were pixels.
        self._start_graphics()
        self.apply_theme(self.config_obj.theme, persist=False)
        if self.services.offline:
            self.notify(
                "Offline mode: network tabs are disabled, local tools still work.",
                title="netzilla",
                severity="warning",
            )
        elif self.services.work_mode:
            self.notify(
                "Work mode: the free services that are for personal or "
                "non-commercial use only are off. SETTINGS (F2) switches it.",
                title="netzilla",
                severity="information",
            )

    async def on_unmount(self) -> None:
        from .graphics import pixels

        pixels.delete_all()
        pixels.set_writer(None)
        await self.services.aclose()

    async def on_tabbed_content_tab_activated(
        self, event: TabbedContent.TabActivated
    ) -> None:
        await self.ensure_tab(event.pane.id or "")

    async def ensure_tab(self, tab_id: str):
        """Build a tab's pane the first time it is opened; returns the pane."""
        pane_class = TAB_CLASSES.get(tab_id)
        if pane_class is None:
            return None
        try:
            holder = self.query_one(f"#{tab_id}", TabPane)
        except Exception:
            return None
        existing = holder.query(pane_class)
        if existing:
            return existing.first()
        pane = pane_class()
        await holder.mount(pane)
        return pane

    # ------------------------------------------------------------- graphics
    @property
    def graphics_setting(self) -> str:
        return self._graphics_override or self.config_obj.graphics

    @property
    def images_setting(self) -> str:
        return self._overrides.get("images") or self.config_obj.images

    @property
    def colours_setting(self) -> str:
        return self._overrides.get("colours") or self.config_obj.colours

    @property
    def glyphs_setting(self) -> str:
        return self._overrides.get("glyphs") or self.config_obj.glyphs

    @property
    def graphics_mode(self) -> str:
        """'pixel' when graphs are drawn as images right now, else 'text'."""
        if not self._pixels_ready:
            return "text"
        return self.terminal.graphics_mode(self.graphics_setting, self.images_setting)

    @property
    def cell_px(self) -> tuple[int, int]:
        return self._cell_px or self.terminal.cell_px or (10, 20)

    @property
    def image_protocol(self) -> str:
        """'kitty', 'iterm2', 'kitty-direct' or 'sixel' — how pixel graphs
        reach this terminal."""
        return self.terminal.image_protocol(self.images_setting)

    @property
    def glyph_tier(self) -> str:
        """'sextant', 'quadrant' or 'half': the block characters text art
        and text graphs are drawn with here."""
        return self.terminal.glyph_tier(self.glyphs_setting)

    @property
    def braille(self) -> bool:
        return self.terminal.braille and self.glyph_tier != "half"

    @property
    def in_window(self) -> bool:
        """True in netzilla's own window (netzilla.exe, netzilla --window)."""
        return bool(getattr(getattr(self, "_driver", None), "is_window", False))

    def _measure_cells(self) -> tuple[int, int] | None:
        """The cell size images are drawn at: netzilla's own window knows its
        cells exactly; Windows Terminal's Sixel cell is always 10 x 20;
        elsewhere what the terminal reports."""
        window_cell = getattr(getattr(self, "_driver", None), "cell_px", None)
        if window_cell:
            return window_cell
        if self.image_protocol == "sixel" and self.terminal.sixel_cell():
            return self.terminal.sixel_cell()
        return termcaps.cell_size_from_ioctl() or self.terminal.cell_px

    def _pixel_blocker(self) -> str:
        """Why pixel graphs can't be drawn in this run even if the terminal
        could show them — '' when nothing stands in the way."""
        from .graphics import plot

        driver = getattr(self, "_driver", None)
        if self.is_headless or driver is None or not hasattr(driver, "write"):
            return "Pixel graphs need a real terminal."
        if not plot.HAVE_PIL:
            return "Pillow is not installed (pipx runpip netzilla install pillow)."
        if getattr(self, "no_color", False):
            return "NO_COLOR is set, and pixel graphs need colour."
        # The image id travels in each placeholder's 24-bit colour, so
        # Textual must be writing truecolour or every id comes out wrong.
        # (Every other protocol carries the picture's own colours.)
        if (getattr(self, "image_protocol", "kitty") == "kitty"
                and getattr(self.console, "color_system", "truecolor") != "truecolor"):
            return ("Textual is drawing in 256 colours here — set COLORTERM=truecolor "
                    "if this terminal has 24-bit colour.")
        return ""

    def _start_graphics(self) -> None:
        """Point the image writer at the terminal when pixels are wanted."""
        from .graphics import pixels, sixel

        wanted = self.terminal.graphics_mode(self.graphics_setting,
                                             self.images_setting) == "pixel"
        usable = wanted and not self._pixel_blocker()
        if usable:
            driver = self._driver
            protocol = self.image_protocol
            if self._pixels_ready and pixels.protocol() != protocol:
                # A different protocol from now on: the old one's pictures go.
                pixels.delete_all()
            layered = self.terminal.layered(protocol)
            pixels.use(protocol, layered=layered, registers=self.terminal.sixel_colours)
            pixels.set_writer(driver.write, tmux=self.terminal.passthrough)
            self._cell_px = self._measure_cells()
            sixel.OVERLAY.reset()
            self._keep_markers = layered and protocol != pixels.KITTY
        elif not self._pixels_ready:
            pixels.set_writer(None)
        # Leaving pixel mode keeps the writer: images already on screen stay
        # until their panels are replaced, and are still deleted then — and
        # at exit — rather than left in the terminal's memory.
        self._pixels_ready = usable

    def get_line_filters(self):
        """Textual's filters, with two of netzilla's: where pictures lie
        beneath the text, marker cells keep the terminal's default
        background (Textual would make it the theme's colour); and where the
        terminal can't draw every block character, the ones it can stand in."""
        filters = list(super().get_line_filters())
        if self._keep_markers:
            filters = [self._kept(f) for f in filters]
        glyphs = self._glyphs_filter()
        if glyphs is not None:
            filters.append(glyphs)
        return filters

    def _kept(self, line_filter):
        from textual.filter import ANSIToTruecolor

        if not isinstance(line_filter, ANSIToTruecolor):
            return line_filter
        kept = self._kept_filters.get(id(line_filter))
        if kept is None or kept.inner is not line_filter:
            from .render import KeepMarkers

            kept = self._kept_filters[id(line_filter)] = KeepMarkers(line_filter)
        return kept

    def _glyphs_filter(self):
        key = (self.glyph_tier, self.braille)
        if key != self._glyph_filter_for:
            from .render import GlyphFilter

            self._glyph_filter_for = key
            self._glyph_filter = GlyphFilter.for_tier(*key)
        return self._glyph_filter

    def _display(self, screen, renderable, *args, **kwargs):
        """Every frame Textual writes. With Sixel graphs, the images under
        any cells this frame overwrites are drawn again straight after it,
        in the same write (graphics/sixel.py)."""
        if renderable is not None:
            overlaid = False
            if self._pixels_ready:
                from .graphics import pixels

                overlaid = pixels.overlaid()
            limit = self.terminal.sgr_limit
            if overlaid or limit:
                renderable = _with_sixels(screen, renderable, overlaid, limit)
        return super()._display(screen, renderable, *args, **kwargs)

    def graphics_why(self) -> str:
        """One sentence for DASH and SETTINGS: why graphs are drawn the way
        they are right now."""
        setting, images = self.graphics_setting, self.images_setting
        if setting == "text":
            return "Set to Text on SETTINGS."
        if self._pixels_ready:
            if setting == "pixel" and not self.terminal.pixel_capable(images):
                if self.image_protocol in self.terminal.image_options():
                    what = termcaps.PROTOCOL_NAMES[self.image_protocol]
                    return (f"Pixel is chosen on SETTINGS: graphs are drawn as {what}, "
                            f"which {self.terminal.label} says it can show.")
                return ("Pixel is chosen on SETTINGS — if graphs show as blank boxes, "
                        "this terminal can't draw them: choose Auto.")
            return self.terminal.graphics_reason(images)
        if self.terminal.graphics_mode(setting, images) == "pixel":
            blocker = self._pixel_blocker()
            if blocker:
                return blocker + " Text graphs."
        return self.terminal.graphics_reason(images)

    def set_graphics(self, setting: str, persist: bool = True) -> str:
        """Switch auto / pixel / text now (SETTINGS, the command palette).
        Returns the mode now in effect."""
        setting = setting if setting in GRAPHICS_MODES else "auto"
        self._graphics_override = None
        self.config_obj.graphics = setting
        if persist:
            try:
                self.config_obj.save()
            except OSError:
                pass
        self._start_graphics()
        self._refresh_static_graphics()
        return self.graphics_mode

    def set_images(self, setting: str, persist: bool = True) -> str:
        """Switch the image protocol (SETTINGS, the command palette); returns
        the protocol now in use."""
        setting = setting if setting in IMAGE_MODES else "auto"
        self._overrides.pop("images", None)
        self.config_obj.images = setting
        self._save(persist)
        self._start_graphics()
        self._refresh_static_graphics()
        return self.image_protocol

    def set_glyphs(self, setting: str, persist: bool = True) -> str:
        """Switch the block characters text art and text graphs use."""
        setting = setting if setting in GLYPH_MODES else "auto"
        self._overrides.pop("glyphs", None)
        self.config_obj.glyphs = setting
        self._save(persist)
        self._glyph_filter_for = None
        self._repaint_everything()
        return self.glyph_tier

    def set_colours(self, setting: str, persist: bool = True) -> str:
        """Switch the colours Textual draws in: right away, every widget
        repainted as for a theme change."""
        setting = setting if setting in COLOUR_MODES else "auto"
        self._overrides.pop("colours", None)
        self.config_obj.colours = setting
        self._save(persist)
        system = self.terminal.colour_system(setting) or self._auto_colour_system()
        try:
            from rich.console import ColorSystem

            self.console._color_system = {
                "truecolor": ColorSystem.TRUECOLOR, "256": ColorSystem.EIGHT_BIT,
                "standard": ColorSystem.STANDARD}.get(system, self.console._color_system)
        except Exception:
            pass
        self._repaint_everything()
        return self.colours_now

    def _repaint_everything(self) -> None:
        """Every widget drawn again from scratch (no cached lines), as after a
        change of colours or block characters."""
        for screen in self.screen_stack:
            for widget in [screen, *screen.walk_children()]:
                cache = getattr(widget, "_styles_cache", None)
                if cache is not None:
                    try:
                        cache.clear()
                    except Exception:
                        pass
                try:
                    widget.refresh()
                except Exception:
                    pass
        for pane in self.query(".results"):
            pane.refresh(layout=True)
        for screen in self.screen_stack:
            if isinstance(screen, CreditsScreen):
                screen.repaint()
        self._refresh_static_graphics()

    def _auto_colour_system(self) -> str:
        """What Textual would pick by itself from the environment."""
        try:
            from rich.console import Console

            probe = Console(force_terminal=True, _environ=dict(__import__("os").environ))
            return probe.color_system or "standard"
        except Exception:
            return "truecolor"

    @property
    def colours_now(self) -> str:
        """'truecolor', '256' or '16': what Textual is drawing in."""
        system = getattr(self.console, "color_system", None) or "truecolor"
        return {"256": "256", "standard": "16", "windows": "16"}.get(system, "truecolor")

    def _save(self, persist: bool) -> None:
        if persist:
            try:
                self.config_obj.save()
            except OSError:
                pass

    def _refresh_static_graphics(self) -> None:
        for pane in self.query("LookupPane"):
            refresh = getattr(pane, "refresh_theme", None)
            if refresh is not None:
                try:
                    refresh()
                except Exception:
                    pass
        # SETTINGS says how graphs are drawn: told whenever that changes.
        for pane in self.query(SettingsPane):
            try:
                pane.refresh_graphics()
            except Exception:
                pass

    def on_resize(self, event) -> None:
        if self.in_window:
            # The window's text size can change (Ctrl + / Ctrl -): pictures
            # follow its new cells, and DASH's TERMINAL panel says so.
            cell = self._measure_cells()
            if cell and cell != self.terminal.cell_px:
                self.terminal = termcaps.with_cell_px(self.terminal, cell)
                termcaps.set_current(self.terminal)
        if self._pixels_ready:
            self._cell_px = self._measure_cells() or self._cell_px

    # ------------------------------------------------------------- themes
    def apply_theme(self, name: str, persist: bool = True) -> None:
        if name not in PALETTES:
            name = DEFAULT_THEME
        self._palette = get_palette(name)
        self.config_obj.theme = name
        try:
            self.theme = name
        except Exception:
            # Older Textual builds without the theme registry: the CSS still
            # renders, it just will not recolour. Never fatal.
            pass
        for pane in self.query(".results"):
            pane.refresh(layout=True)
        for screen in self.screen_stack:
            if isinstance(screen, CreditsScreen):
                screen.repaint()
        self._refresh_static_graphics()
        if persist:
            try:
                self.config_obj.save()
            except OSError:
                pass

    def action_cycle_theme(self) -> None:
        current = self.config_obj.theme
        index = THEME_NAMES.index(current) if current in THEME_NAMES else 0
        nxt = THEME_NAMES[(index + 1) % len(THEME_NAMES)]
        self.apply_theme(nxt)
        self.notify(
            get_palette(nxt).label, title="Theme", severity="information", timeout=2
        )

    # ------------------------------------------------------------ actions
    async def action_show_tab(self, tab_id: str) -> None:
        tab_id = resolve_tab(tab_id) or tab_id
        try:
            tabs = self.query_one("#tabs", TabbedContent)
        except Exception:
            return
        if tab_id != tabs.active and self.screen.focused is not None:
            # Textual hands the focus of a widget that is hidden to a sibling
            # of it, and a sibling in the tab being left (the next button of
            # its row) took that tab straight back: F1 on INT moved to IFTOP
            # SNAPSHOT instead of opening DASH. Let go of it first.
            self.screen.set_focus(None)
        tabs.active = tab_id
        await self.ensure_tab(tab_id)

    def _active_pane(self):
        try:
            active = self.query_one("#tabs", TabbedContent).active_pane
        except Exception:
            return None
        if active is None:
            return None
        for child in active.children:
            return child
        return None

    def action_toggle_controls(self) -> None:
        """Roll the active tab's control box up (or back down)."""
        pane = self._active_pane()
        toggle = getattr(pane, "toggle_controls", None)
        if toggle is not None:
            toggle()

    def action_copy_output(self) -> None:
        """Copy the active tab's results as plain text (F4)."""
        from . import clipboard

        pane = self._active_pane()
        text = clipboard.pane_text(pane) if pane is not None else ""
        if not text.strip():
            self.notify("Nothing to copy on this tab yet — run something first.",
                        title="Copy output", severity="warning", timeout=3)
            return
        how = clipboard.copy(text, self)
        lines = text.count("\n") + 1
        self.notify(f"{lines} lines copied — {how}.", title="Copy output",
                    severity="information", timeout=4)

    # ------------------------------------------------------------ work mode
    def set_work_mode(self, on: bool, persist: bool = True) -> bool:
        """Switch work mode now (SETTINGS, the command palette) and, unless
        told not to, save it. Returns the state now in effect."""
        on = bool(on)
        self.config_obj.work_mode = on
        self.services.work_mode = on
        if persist:
            try:
                self.config_obj.save()
            except OSError:
                pass
        self._show_work_mode()
        for pane in [*self.query(DashboardPane), *self.query(SettingsPane)]:
            try:
                pane.refresh_work_mode()
            except Exception:
                pass
        return on

    def _show_work_mode(self) -> None:
        """The header says so while work mode is on."""
        self.sub_title = (f"v{__version__} · WORK MODE" if self.services.work_mode
                          else f"v{__version__}")

    def action_toggle_work_mode(self) -> None:
        on = self.set_work_mode(not self.services.work_mode)
        from . import workmode

        self.notify(
            (f"On: {workmode.names()} are off." if on
             else "Off: every service is available again."),
            title="Work mode", severity="information", timeout=6)

    def action_show_credits(self) -> None:
        """SETTINGS -> CREDITS, or Ctrl+P "Credits"."""
        if not isinstance(self.screen, CreditsScreen):
            self.push_screen(CreditsScreen())

    def action_clear_cache(self) -> None:
        removed = self.services.store.clear_cache()
        self.notify(
            f"{removed} cached responses cleared.",
            title="Cache",
            severity="information",
            timeout=3,
        )

    # ------------------------------------------------------- command palette
    def get_system_commands(self, screen: Screen) -> Iterable[SystemCommand]:
        """Ctrl+P: every tab, every theme, the graphics mode and the actions
        bound to keys — netzilla's own theme list replaces Textual's, which
        would switch the chrome without the results following."""
        for tab_id, label, _cls in TABS:
            yield SystemCommand(
                f"Go to {label}", f"Open the {label} tab",
                lambda tab_id=tab_id: self.run_worker(self.action_show_tab(tab_id)),
            )
        for name, palette in PALETTES.items():
            yield SystemCommand(
                f"Theme: {palette.label.split(' — ')[0]}", palette.label,
                lambda name=name: self.apply_theme(name), discover=False,
            )
        for mode, help_text in (
            ("auto", "Pixel graphs when the terminal can show them, text otherwise"),
            ("pixel", "Always draw graphs as images (kitty, iTerm2 or Sixel images)"),
            ("text", "Always draw graphs with text characters"),
        ):
            yield SystemCommand(
                f"Graphics: {mode}", help_text,
                lambda mode=mode: self._palette_graphics(mode), discover=False,
            )
        for mode in IMAGE_MODES:
            yield SystemCommand(
                f"Images: {mode}", "How pixel graphs reach the terminal: "
                + (termcaps.PROTOCOL_NAMES.get(mode) or "the best this terminal has"),
                lambda mode=mode: self._palette_setting("images", mode), discover=False,
            )
        for mode in COLOUR_MODES:
            yield SystemCommand(
                f"Colours: {mode}", "The colours netzilla draws in: "
                + (termcaps.COLOUR_NAMES.get(mode) or "what this terminal has"),
                lambda mode=mode: self._palette_setting("colours", mode), discover=False,
            )
        for mode in GLYPH_MODES:
            yield SystemCommand(
                f"Glyphs: {mode}", "Block characters for text art and graphs: "
                + (termcaps.GLYPH_NAMES.get(mode) or "what this terminal draws cleanly"),
                lambda mode=mode: self._palette_setting("glyphs", mode), discover=False,
            )
        yield SystemCommand("Copy output", "Copy the active tab's results (F4)",
                            self.action_copy_output)
        yield SystemCommand("Hide / show controls", "Roll the control box up or down (F3)",
                            self.action_toggle_controls)
        yield SystemCommand("Clear cache", "Forget every cached API response (Ctrl+R)",
                            self.action_clear_cache)
        yield SystemCommand("Credits", "Everything netzilla uses that other people "
                            "made, and the licence or terms of each",
                            self.action_show_credits)
        yield SystemCommand(
            "Work mode: " + ("switch off" if self.services.work_mode else "switch on"),
            "Turn off the free services whose terms are for personal or "
            "non-commercial use only (also on SETTINGS)",
            self.action_toggle_work_mode)
        if self.in_window:
            for title, help_text, action in (
                ("Window: CRT glow and scanlines", "Turn the CRT look on or off", "crt"),
                ("Window: bigger text", "Larger text, fewer cells (Ctrl +)", "zoom_in"),
                ("Window: smaller text", "Smaller text, more cells (Ctrl -)", "zoom_out"),
                ("Window: text size to fit DASH", "The size at which 160 x 50 fits the "
                 "screen (Ctrl 0)", "zoom_reset"),
                ("Window: full screen", "Fill the screen, or go back (F11)", "fullscreen"),
            ):
                yield SystemCommand(title, help_text,
                                    lambda action=action: self._driver.window_command(action))
        yield SystemCommand("Quit", "Quit netzilla (Q)", self.action_quit)
        if screen.query("HelpPanel"):
            yield SystemCommand("Keys", "Hide the keys and widget help panel",
                                self.action_hide_help_panel)
        else:
            yield SystemCommand("Keys", "Show the keys available here",
                                self.action_show_help_panel)
        yield SystemCommand(
            "Screenshot", "Save an SVG screenshot of the current screen",
            lambda: self.set_timer(0.1, self.deliver_screenshot),
        )

    def _palette_graphics(self, mode: str) -> None:
        now = self.set_graphics(mode)
        self.notify(f"Graphics: {mode} — graphs are drawn as {now}.",
                    title="Graphics", timeout=3)

    def _palette_setting(self, which: str, mode: str) -> None:
        if which == "images":
            now = termcaps.PROTOCOL_NAMES.get(self.set_images(mode), "")
            if self.graphics_mode != "pixel":
                now += " (graphs are text: Graphics is not Pixel here)"
        elif which == "colours":
            now = termcaps.COLOUR_NAMES.get(self.set_colours(mode), "")
        else:
            now = termcaps.GLYPH_NAMES.get(self.set_glyphs(mode), "")
        self.notify(f"{which.capitalize()}: {mode} — {now}.", title="Display", timeout=3)


def _option(value: str | None) -> str | None:
    value = (value or "").strip().lower()
    if value in ("24-bit", "24bit", "rgb", "true"):
        return "truecolor"
    return value or None


class _colour_system:
    """Textual's colour system set (for a moment) to `system`: None leaves
    it as Textual would choose."""

    def __init__(self, system: str | None) -> None:
        self.system = system

    def __enter__(self):
        if self.system:
            from textual import constants

            self.saved = constants.COLOR_SYSTEM
            constants.COLOR_SYSTEM = self.system
        return self

    def __exit__(self, *exc) -> None:
        if self.system:
            from textual import constants

            constants.COLOR_SYSTEM = self.saved


def _with_sixels(screen, update, overlaid: bool = True, sgr_limit: int = 0):
    """`update` (a Textual compositor update) with the image overlay's
    redraws appended to what it writes, and its colour sequences cut to
    `sgr_limit` parameters each where the terminal reads no more (mlterm);
    anything else passes unchanged."""
    try:
        from textual._compositor import CompositorUpdate
    except Exception:
        return update
    if not isinstance(update, CompositorUpdate):
        return update

    class WithSixels(CompositorUpdate):
        def render_segments(self, console) -> str:
            text = update.render_segments(console)
            if sgr_limit:
                from .render import split_sgr

                text = split_sgr(text, sgr_limit)
            if not overlaid:
                return text
            try:
                from .graphics import sixel

                return text + sixel.overlay(screen, update)
            except Exception:
                return text

        def __rich_console__(self, console, options):
            yield from update.__rich_console__(console, options)

    return WithSixels()
