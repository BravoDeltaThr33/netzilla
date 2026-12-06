"""Tests for netzilla 4.9.3: DASH's panels in a new order.

  * three rows on a wide terminal: NETWORK beside its live NETWORK PULSE on
    top; THIS MACHINE, TERMINAL and LOCAL TOOLING in the middle; API QUOTA,
    API KEYS and DATA & CACHE at the bottom; the panel borders line up from
    row to row
  * the pulse redraws only its own row, the top one, and its graphs are
    built exactly as wide as the cell they land in, and seven rows tall
  * the order holds on narrower terminals (two columns, one column)
  * it still fits 160 x 50 in a pixel terminal (kitty placeholders, as in
    Ghostty) and in Tilix (text), before and after REFRESH: DATA & CACHE
    shows the cache on one line, and the status line sits right under the
    controls, so the new top row costs no extra line
  * DASH's buttons stay where every other tab's buttons are

Nothing here touches the network: this machine, its network and the
public-IP answer are canned (documentation addresses only), and the
terminal is described by its answers.
"""

from __future__ import annotations

import asyncio
import io
import pathlib
import re

import pytest
from rich.console import Console

from netzilla import __version__, clipboard, termcaps
from netzilla.graphics import kitty

ROOT = pathlib.Path(__file__).resolve().parent.parent

ROW_IDS = ("dash-row-1", "dash-row-2", "dash-row-3")
TOP = ("NETWORK", "NETWORK PULSE")
MIDDLE = ("THIS MACHINE", "TERMINAL", "LOCAL TOOLING")
BOTTOM = ("API QUOTA", "API KEYS", "DATA & CACHE")
ORDER = TOP + MIDDLE + BOTTOM

# What THIS MACHINE and its tools look like on an ordinary Linux box.
FACTS = {
    "tools": [(name, True) for name in
              ("ping", "traceroute", "tracepath", "mtr", "dig", "whois", "openssl")],
    "speed_ok": False,
    "speed_label": "built in",
    "snapshot": (56193, "2026-09-19 00:00:00"),
    "oui": 54061,
    "system": {"host": "workstation", "os": "Debian GNU/Linux 12 (bookworm)",
               "kernel": "Linux 6.1.0-28-amd64", "uptime": "3h 12m",
               "load": "0.42 0.37 0.30 · 8 CPUs", "memory": "5.1 / 31.2 GiB used (16%)",
               "python": "3.12.3", "textual": "8.2.8", "netzilla": __version__},
    "dns": (["192.0.2.1", "192.0.2.2"], "via systemd-resolved"),
}

# The default interface, as network_facts() reports it.
NETS = {
    "ethernet": {"iface": "enp3s0", "kind": "ethernet", "state": "UP", "mac": "",
                 "ipv4": ["192.0.2.23/24"], "ipv6": [], "gateways": ["192.0.2.1"],
                 "wifi": {}, "count": 2},
    "wifi": {"iface": "wlp2s0", "kind": "wireless", "state": "UP", "mac": "",
             "ipv4": ["192.0.2.23/24"], "ipv6": [], "gateways": ["192.0.2.1"],
             "wifi": {"connected": True, "ssid": "ExampleNet-5G", "signal_dbm": -54,
                      "rx_bitrate": 866.7},
             "count": 3},
    "wifi-ipv6": {"iface": "wlp2s0", "kind": "wireless", "state": "UP", "mac": "",
                  "ipv4": ["192.0.2.23/24"],
                  "ipv6": ["2001:db8:4f2a:1c00:9e3b:21ff:fe4a:77c1/64"],
                  "gateways": ["192.0.2.1", "fe80::1"],
                  "wifi": {"connected": True, "ssid": "ExampleNet-5G", "signal_dbm": -54,
                           "rx_bitrate": 866.7},
                  "count": 3},
}

# What REFRESH learns from ip-api.com.
PUBLIC = {"query": "198.51.100.77", "isp": "Example Net", "as": "AS64500 Example Net",
          "city": "Example City", "regionName": "Example Region", "country": "Exampleland"}

# A Ghostty is told apart by its environment; kitty-protocol images with
# Unicode placeholders, as in kitty.
GHOSTTY = {"TERM": "xterm-ghostty", "TERM_PROGRAM": "ghostty",
           "TERM_PROGRAM_VERSION": "1.1.3", "COLORTERM": "truecolor"}
# Tilix's own answer to netzilla's start-up questions (as in test_v49).
TILIX = ({"TERM": "xterm-256color", "COLORTERM": "truecolor", "VTE_VERSION": "7600",
          "TILIX_ID": "x"},
         b"\x1bP>|VTE(7600)\x1b\\\x1b[>61;7600;1c\x1b[4;432;720t\x1b[8;24;80t\x1bP0$r\x1b\\"
         b"\x1b[1;2R\x1b[1;2R\x1b[?61;1;21;22c")


@pytest.fixture(autouse=True)
def _no_writer():
    kitty.set_writer(None)
    yield
    kitty.set_writer(None)


# ------------------------------------------------------------- harness
def _counters(step: int) -> dict:
    keys = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
            "rx_errs", "tx_errs", "rx_drop", "tx_drop")
    one = {key: 0 for key in keys}
    one.update(rx_bytes=1_250_000 * step, tx_bytes=125_000 * step,
               rx_packets=900 * step, tx_packets=300 * step)
    return {name: dict(one) for name in ("enp3s0", "wlp2s0")}


def _setup(monkeypatch, net="ethernet", dns=None, terminal="tilix"):
    from netzilla.app import NetzillaApp
    from netzilla.clients import ip_api
    from netzilla.local import netif
    from netzilla.screens import dashboard
    from netzilla.services import ApiResult

    facts = dict(FACTS, dns=dns or FACTS["dns"])
    monkeypatch.setattr(dashboard, "local_facts", lambda: dict(facts))

    async def network_facts():
        return dict(NETS[net])

    async def lookup(services, ip=""):
        return ApiResult.success("ip-api", dict(PUBLIC))

    monkeypatch.setattr(dashboard, "network_facts", network_facts)
    monkeypatch.setattr(ip_api, "lookup", lookup)
    steps = iter(range(1, 100_000))
    monkeypatch.setattr(netif, "read_counters", lambda: _counters(next(steps)))
    if terminal == "ghostty":
        monkeypatch.setattr(termcaps, "_CURRENT", termcaps.detect(GHOSTTY, windows=False))
        monkeypatch.setattr(NetzillaApp, "_pixel_blocker", lambda self: "")
    else:
        env, replies = TILIX
        monkeypatch.setattr(termcaps, "_CURRENT",
                            termcaps.detect(env, replies, None, chars=(80, 24), windows=False))


def _app(tmp_path, **kwargs):
    from netzilla.app import NetzillaApp

    return NetzillaApp(config_path=tmp_path / "config.toml", offline=True, **kwargs)


def _screen_text(app) -> list[str]:
    console = Console(width=app.size.width, height=app.size.height, file=io.StringIO(),
                      force_terminal=True, color_system=None, record=True)
    console.print(app.screen._compositor.render_update(
        full=True, screen_stack=app._background_screens))
    text = "".join(seg.text for seg in console._record_buffer if not seg.control)
    return text.split("\n")[: app.size.height]


def _dash(tmp_path, script, size=(160, 50), pixel=False, refresh=False):
    """Open DASH (in pixels when asked), press REFRESH if asked, then run
    `script(app, pane, pilot)`."""
    written: list = []

    async def go():
        app = _app(tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            if pixel:
                kitty.set_writer(written.append)
                app._pixels_ready = True
                app._cell_px = (10, 20)
                app._refresh_static_graphics()
                await pilot.pause(0.2)
            pane = app._active_pane()
            if refresh:
                await pane.execute("refresh")
                await pilot.pause(0.3)
            return await script(app, pane, pilot)

    return asyncio.run(go())


def _title_at(lines: list[str], title: str) -> tuple[int, int]:
    """(line, column) of a panel's title in its top border."""
    pattern = re.compile(r"┌─  " + re.escape(title) + r"(  ─| — )")
    for number, line in enumerate(lines):
        match = pattern.search(line)
        if match:
            return number, match.start()
    raise AssertionError(f"{title} not on screen")


def _corners(line: str) -> list[int]:
    return [index for index, char in enumerate(line) if char == "┐"]


# ----------------------------------------------------------- version
def test_version_is_493():
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    assert __version__ == "4.9.3"
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == __version__


def test_docs_name_493():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    assert " netzilla 4.9.3\n" in readme_txt
    assert " 4.9.3 — " in readme_txt
    assert "netzilla-4.9.3.tar.gz" in readme_txt
    assert "netzilla-4.9.2.tar.gz" not in readme_txt
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Version 4.9.3." in readme_md and "**4.9.3**" in readme_md
    friend = (ROOT / "INSTALL-FOR-FRIEND.txt").read_text(encoding="utf-8")
    assert "Installing netzilla 4.9.3" in friend
    assert "netzilla-4.9.3-friend.tar.gz" in friend
    assert "4.9.2" not in friend


def test_docs_describe_dash_in_its_new_order():
    """Each description of DASH names its panels top row first."""
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    row = next(line for line in readme_md.splitlines() if line.startswith("| **DASH** |"))
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    tabs = readme_txt.split(" 2. WHAT YOU GET", 1)[1]
    dash = " ".join(tabs.split("  DASH ", 1)[1].split("  IP LOOKUP ", 1)[0].split())
    friend = (ROOT / "INSTALL-FOR-FRIEND.txt").read_text(encoding="utf-8")
    opens = " ".join(friend.split("The app opens on DASH:", 1)[1].split("Press REFRESH", 1)[0].split())
    for text in (row, dash, opens):
        low = text.lower()
        assert low.index("network") < low.index("this machine") < low.index("terminal"), text
        assert low.index("local tools") < low.index("quota"), text


# ----------------------------------------------------------- the rows
def test_dash_rows_are_network_then_machine_then_quota(tmp_path, monkeypatch):
    _setup(monkeypatch, net="wifi")

    async def script(app, pane, pilot):
        regions = {name: pane.query_one(f"#{name}").region for name in ROW_IDS}
        return regions, _screen_text(app)

    regions, lines = _dash(tmp_path, script)
    found = {title: _title_at(lines, title) for title in ORDER}
    for row_id, titles in zip(ROW_IDS, (TOP, MIDDLE, BOTTOM)):
        top = regions[row_id].y
        assert {found[title][0] for title in titles} == {top}, (row_id, titles)
        columns = [found[title][1] for title in titles]
        assert columns == sorted(columns), titles               # left to right
    assert regions["dash-row-1"].y < regions["dash-row-2"].y < regions["dash-row-3"].y


def test_panel_borders_line_up_from_row_to_row(tmp_path, monkeypatch):
    _setup(monkeypatch, net="ethernet")

    async def script(app, pane, pilot):
        return [pane.query_one(f"#{name}").region.y for name in ROW_IDS], _screen_text(app)

    tops, lines = _dash(tmp_path, script)
    top, middle, bottom = (_corners(lines[y]) for y in tops)
    assert len(top) == 2 and len(middle) == 3
    assert middle == bottom
    # NETWORK ends where THIS MACHINE does; the pulse where LOCAL TOOLING does.
    assert top == [middle[0], middle[2]]


def test_the_pulse_graphs_fill_their_two_columns(tmp_path, monkeypatch):
    from netzilla.render import grid_layout
    from netzilla.screens.dashboard import MIN_COLUMN, PULSE_ROWS

    _setup(monkeypatch, net="ethernet")

    async def script(app, pane, pilot):
        await pilot.pause(2.3)                       # a couple of samples
        row = pane.query_one("#dash-row-1")
        return row.region, _screen_text(app), pane._row_width()

    region, lines, width = _dash(tmp_path, script)
    cells = dict(grid_layout(width, [1, 2], min_width=MIN_COLUMN, max_cols=3)[0])
    assert cells[1] == 2 * cells[0] + 1                 # two columns and the gap
    captions = next(line for line in lines[region.y:region.bottom] if "▼ Download" in line)
    assert "▲ Upload" in captions                      # side by side, not cropped
    # Seven rows tall, as tall as NETWORK once REFRESH has added the public IP.
    assert PULSE_ROWS == 7
    assert sum("┤" in line for line in lines[region.y:region.bottom]) == PULSE_ROWS
    assert re.search(r"NETWORK PULSE — ENP3S0", lines[region.y])
    assert re.search(r"live · one sample a second · \d+ so far", lines[region.bottom - 1])


def test_the_pulse_redraws_only_the_top_row(tmp_path, monkeypatch):
    _setup(monkeypatch, net="ethernet")

    async def script(app, pane, pilot):
        rows = [pane.query_one(f"#{name}") for name in ROW_IDS]
        before = [row.content for row in rows]
        samples = len(pane._pulse_down)
        await pilot.pause(2.3)
        after = [row.content for row in rows]
        return before, after, samples, len(pane._pulse_down)

    before, after, samples, later = _dash(tmp_path, script)
    assert later > samples
    assert after[0] is not before[0]                   # NETWORK and the pulse
    assert after[1] is before[1] and after[2] is before[2]


@pytest.mark.parametrize("size", [(120, 50), (90, 50)])
def test_narrower_terminals_keep_the_order(tmp_path, monkeypatch, size):
    _setup(monkeypatch, net="wifi")

    async def script(app, pane, pilot):
        return clipboard.pane_text(pane)

    text = _dash(tmp_path, script, size=size)
    lines = text.splitlines()
    places = [_title_at(lines, title) for title in ORDER]
    assert places == sorted(places), places


def test_data_and_cache_shows_the_cache_on_one_line(tmp_path, monkeypatch):
    _setup(monkeypatch)

    async def script(app, pane, pilot):
        console = Console(width=52, file=io.StringIO(), color_system=None)
        console.print(pane._data_panel())
        on = console.file.getvalue()
        pane.services.store.enabled = False
        console = Console(width=52, file=io.StringIO(), color_system=None)
        console.print(pane._data_panel())
        return on, console.file.getvalue()

    on, off = _dash(tmp_path, script)
    assert re.search(r"CACHE\s+on · 0 answers", on)
    assert re.search(r"CACHE\s+off · 0 answers", off)
    assert "CACHED ANSWERS" not in on
    assert len(on.splitlines()) == 8                   # six rows and the border


# --------------------------------------------------- 160 x 50, still
async def _fit(app, pane, pilot):
    regions = {name: pane.query_one(f"#{name}").region for name in ROW_IDS}
    return regions, pane.results.max_scroll_y, app.screen.size.height, app.graphics_mode


@pytest.mark.parametrize("terminal", ["ghostty", "tilix"])
@pytest.mark.parametrize("net,dns,refresh", [
    ("ethernet", None, False),
    ("wifi-ipv6", None, False),
    # After REFRESH NETWORK grows to nine lines: two resolvers, public IP,
    # ISP and a location that wraps. 4.9.2 fitted these; 4.9.3 must too.
    ("ethernet", None, True),
    ("wifi", (["192.0.2.1"], "via systemd-resolved"), True),
])
def test_dash_still_fits_160_by_50(tmp_path, monkeypatch, terminal, net, dns, refresh):
    _setup(monkeypatch, net=net, dns=dns, terminal=terminal)
    pixel = terminal == "ghostty"
    regions, overflow, height, mode = _dash(tmp_path, _fit, pixel=pixel, refresh=refresh)
    assert mode == ("pixel" if pixel else "text")
    assert overflow == 0, regions
    assert all(r.height > 0 and r.bottom <= height - 1 for r in regions.values()), regions


def test_refresh_lands_in_the_top_row(tmp_path, monkeypatch):
    _setup(monkeypatch, net="ethernet")

    async def script(app, pane, pilot):
        region = pane.query_one("#dash-row-1").region
        return _screen_text(app)[region.y:region.bottom]

    top = "\n".join(_dash(tmp_path, script, refresh=True))
    assert "198.51.100.77" in top and "AS64500" in top
    assert "NETWORK PULSE" in top


# ------------------------------------------------- controls, buttons
def test_status_line_sits_right_under_the_controls(tmp_path, monkeypatch):
    _setup(monkeypatch)

    async def script(app, pane, pilot):
        dash = (pane.query_one(".control-bar").region, pane.query_one("#dash-status").region)
        await app.action_show_tab("ip")
        await pilot.pause(0.3)
        other = app._active_pane()
        return dash, (other.query_one(".control-bar").region, other.results.region)

    (controls, status), (other_controls, other_results) = _dash(tmp_path, script)
    assert status.y == controls.bottom                  # no blank line on DASH
    assert other_results.y == other_controls.bottom + 1    # the other tabs keep theirs


def test_dash_buttons_stay_lined_up_with_the_other_tabs(tmp_path, monkeypatch):
    from textual.widgets import Button

    _setup(monkeypatch)

    async def script(app, pane, pilot):
        def first_two(tab_pane):
            buttons = [b for b in tab_pane.query(Button) if b.id and b.id.startswith("act-")]
            return [(b.region.x, b.region.width) for b in buttons[:2]]

        dash = first_two(pane)
        await app.action_show_tab("ip")
        await pilot.pause(0.3)
        return dash, first_two(app._active_pane())

    dash, other = _dash(tmp_path, script)
    assert len(dash) == 2 and dash == other
