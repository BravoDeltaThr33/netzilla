"""Tests for netzilla 4.9: the best rendering each terminal can give.

  * detection from what real terminals answered (kitty, Konsole, mlterm,
    foot, xterm as a VT340 and as itself, Tilix, rxvt-unicode, st and
    Alacritty, each captured from the terminal itself): the image protocol,
    the cell size and where it came from, the colours, the block characters,
    ambiguous widths and the name to show
  * the image protocols beyond kitty's placeholders: kitty images placed
    directly (Konsole, an older kitty), iTerm2 inline images (iTerm2,
    WezTerm, mlterm) and Sixel without the Windows Terminal restriction
    (foot, xterm, mlterm), with xterm's 1000-pixel limit
  * the fallbacks: quadrants and half blocks where sextants would come out
    wrong, 256 and 16 colours, mlterm's ten-parameter colour sequences
  * --images, --colours and --glyphs, the same on SETTINGS and in the
    command palette, saved in config.toml
  * F1–F12 leave a tab even when one of its buttons has the focus

Nothing here touches the network or the terminal running the tests.
"""

from __future__ import annotations

import asyncio
import base64
import io
import re

import pytest
from rich.segment import Segment
from rich.style import Style

from netzilla import __version__, termcaps
from netzilla.config import Config
from netzilla.graphics import pixels, plot, sixel

needs_pil = pytest.mark.skipif(not plot.HAVE_PIL, reason="Pillow not installed")


# What each terminal answered netzilla's probe with, word for word, with
# the environment it ran in, its TIOCGWINSZ cell size and its size in
# characters.
FOUND = {
    "kitty": (
        {"TERM": "xterm-kitty", "COLORTERM": "truecolor", "KITTY_WINDOW_ID": "1"},
        b"\x1bP>|kitty(0.32.2)\x1b\\\x1b[>1;4000;32c\x1b_Gi=31;OK\x1b\\\x1b[6;18;9t"
        b"\x1b[4;900;1440t\x1b[8;50;160t\x1bP0+r524742\x1b\\\x1bP0+r5463\x1b\\"
        b"\x1bP1+r636f6c6f7273=323536\x1b\\\x1bP1$r38:2:1:2:3m\x1b\\\x1b[1;2R\x1b[1;2R"
        b"\x1b[?62;c",
        (9, 18), (160, 50)),
    "konsole": (
        {"TERM": "xterm-256color", "COLORTERM": "truecolor", "KONSOLE_VERSION": "230805"},
        b"\x1bP>|Konsole 23.08.5\x1b\\\x1b[>1;115;0c\x1b_Gi=31;OK\x1b\\\x1b_Gi=32;OK\x1b\\"
        b"\x1b[6;17;8t\x1b[4;918;1376t\x1b[8;54;172t"
        b"\x1b]1337;ReportCellSize=17.0;8.0;1.0\x07\x1b[1;2R\x1b[1;2R\x1b[?62;1;4c",
        (8, 17), (172, 54)),
    "mlterm": (
        {"TERM": "mlterm", "COLORTERM": "truecolor", "MLTERM": "3.9.3"},
        b"\x1bP>|mlterm(3.9.3)\x1b\\\x1b[>24;279;0c\x1b[6;19;10t\x1b[4;456;800t"
        b"\x1b[8;24;80t\x1bP0+r\x1b\\\x1bP1$r0;38;5;16m\x1b\\\x1b[1;2R\x1b[1;2R"
        b"\x1b[?63;1;2;3;4;6;7;15;18;22;29c",
        (10, 19), (80, 24)),
    "foot": (
        {"TERM": "foot", "COLORTERM": "truecolor"},
        b"\x1bP>|foot(1.16.2)\x1b\\\x1b[>1;011602;0c\x1b[6;13;6t\x1b[4;1196;1920t"
        b"\x1b[8;92;320t\x1bP1+r524742=38\x1b\\\x1bP1+r5463\x1b\\"
        b"\x1bP1+r636f6c6f7273=323536\x1b\\\x1bP1$r0;38:2::1:2:3m\x1b\\\x1b[1;2R\x1b[1;2R"
        b"\x1b[?62;4;22c",
        (6, 13), (320, 92)),
    "xterm-vt340": (
        {"TERM": "xterm", "XTERM_VERSION": "XTerm(390)"},
        b"\x1bP>|XTerm(390)\x1b\\\x1b[>19;390;0c\x1bP1$r0;38:2::1:2:3m\x1b\\\x1b[1;2R"
        b"\x1b[1;2R\x1b[?63;1;2;4;6;9;15;16;22;28c\x1b[?1;0;1024S\x1b[?2;0;640;360S"
        b"\x1b[?63;1;2;4;6;9;15;16;22;28c",
        (8, 15), (80, 24)),
    "xterm": (
        {"TERM": "xterm", "XTERM_VERSION": "XTerm(390)"},
        b"\x1bP>|XTerm(390)\x1b\\\x1b[>41;390;0c\x1bP1$r0;38:2::1:2:3m\x1b\\\x1b[1;2R"
        b"\x1b[1;2R\x1b[?64;1;2;6;9;15;16;17;18;21;22;28c",
        (8, 15), (80, 24)),
    "tilix": (
        {"TERM": "xterm-256color", "COLORTERM": "truecolor", "VTE_VERSION": "7600",
         "TILIX_ID": "x"},
        b"\x1bP>|VTE(7600)\x1b\\\x1b[>61;7600;1c\x1b[4;432;720t\x1b[8;24;80t\x1bP0$r\x1b\\"
        b"\x1b[1;2R\x1b[1;2R\x1b[?61;1;21;22c",
        None, (80, 24)),
    "urxvt": (
        {"TERM": "rxvt-unicode-256color", "COLORTERM": "rxvt-xpm"},
        b"\x1b[>85;95;0c\x1b[4;316;496t\x1b[8;24;80t\x1b[1;2R\x1b[1;2R\x1b[?1;2c",
        (6, 13), (80, 24)),
    "st": ({"TERM": "st-256color"}, b"\x1b[1;2R\x1b[1;2R\x1b[?6c", (7, 14), (80, 24)),
    "alacritty": (
        {"TERM": "alacritty", "COLORTERM": "truecolor"},
        b"\x1b[>0;2300;1c\x1b[4;594;792t\x1b[8;33;88t\x1b[1;2R\x1b[1;2R\x1b[?6c",
        (9, 18), (88, 33)),
}


def found(name, **changes):
    env, replies, ioctl, chars = FOUND[name]
    env = {**env, **changes.pop("env", {})}
    replies = changes.pop("replies", replies)
    ioctl = changes.pop("ioctl", ioctl)
    return termcaps.detect(env, replies, ioctl, chars=chars, windows=False, **changes)


def _app(tmp_path, **kwargs):
    from netzilla.app import NetzillaApp

    return NetzillaApp(config_path=tmp_path / "config.toml", offline=True, **kwargs)


def _run(app, script, size=(160, 50)):
    async def go():
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause(0.2)
            return await script(app, pilot)

    return asyncio.run(go())


@pytest.fixture(autouse=True)
def _overlay_back_to_sixel():
    """Every test starts and ends with the overlay as 4.8 left it."""
    sixel.set_mode(sixel.SIXEL_MODE)
    yield
    sixel.set_mode(sixel.SIXEL_MODE)
    sixel.OVERLAY.uploaded.clear()
    pixels.use(pixels.KITTY)


def test_version_is_4_9():
    assert tuple(int(p) for p in __version__.split(".")[:2]) >= (4, 9), __version__


# ====================================================== real terminals
def test_kitty_keeps_its_unicode_placeholders():
    info = found("kitty")
    assert info.label == "kitty 0.32.2" and info.placeholders
    assert info.image_options() == ("kitty",) and info.image_protocol() == "kitty"
    assert info.graphics_mode("auto") == "pixel"
    assert info.cell_px == (9, 18) and info.cell_exact and "16 t" in info.cell_how
    assert (info.colours, info.glyphs, info.sgr_limit) == ("truecolor", "sextant", 0)


def test_konsole_draws_kitty_images_placed_directly():
    info = found("konsole")
    assert info.label == "Konsole 23.08.5" and info.identified_by == "XTVERSION reply"
    assert info.kitty_direct and not info.placeholders and info.sixel
    assert info.image_options() == ("kitty-direct", "sixel")
    assert info.image_protocol() == "kitty-direct" and info.graphics_mode("auto") == "pixel"
    assert info.layered("kitty-direct") and info.layered("sixel")
    assert info.cell_px == (8, 17) and info.cell_exact
    assert "placed directly" in info.graphics_reason()
    assert info.glyphs == "sextant"


def test_konsole_before_22_04_has_no_kitty_images():
    info = termcaps.detect({"KONSOLE_VERSION": "220300", "TERM": "xterm-256color"}, b"")
    assert info.name == "konsole" and not info.kitty_direct
    assert "kitty-direct" not in info.image_options()


def test_an_old_kitty_draws_placed_images_instead_of_text():
    info = termcaps.detect({"TERM": "xterm-kitty"},
                           b"\x1bP>|kitty(0.26.5)\x1b\\\x1b_Gi=31;OK\x1b\\\x1b[?62;c")
    assert not info.placeholders and info.kitty_direct
    assert info.image_protocol() == "kitty-direct" and info.graphics_mode("auto") == "pixel"
    assert "0.28.0" in info.graphics_reason()


def test_mlterm_draws_iterm2_images_and_quadrants():
    info = found("mlterm")
    assert info.label == "mlterm 3.9.3" and info.iterm_images and info.sixel
    assert info.image_options() == ("iterm2", "sixel")
    assert info.image_protocol() == "iterm2" and info.graphics_mode("auto") == "pixel"
    assert not info.layered("iterm2")
    assert info.cell_px == (10, 19)
    # mlterm takes sextants from the font: quadrants unless asked
    assert info.glyphs == "quadrant" and "font" in info.glyphs_how
    assert info.glyph_tier("sextant") == "sextant"
    assert info.sgr_limit == 10


def test_wezterm_and_iterm2_draw_iterm2_images():
    wezterm = termcaps.detect(
        {"TERM_PROGRAM": "WezTerm", "TERM_PROGRAM_VERSION": "20240203-110809-5046fc22"},
        b"\x1bP>|WezTerm 20240203-110809-5046fc22\x1b\\\x1b[6;19;9t\x1b[?65;4;6;18;22c",
        windows=False)
    assert wezterm.name == "wezterm" and wezterm.image_protocol() == "iterm2"
    assert wezterm.graphics_mode("auto") == "pixel"
    iterm = termcaps.detect(
        {"TERM_PROGRAM": "iTerm.app", "TERM_PROGRAM_VERSION": "3.5.4", "LC_TERMINAL": "iTerm2"},
        b"\x1bP>|iTerm2 3.5.4\x1b\\\x1b]1337;ReportCellSize=17.0;8.0;2.0\x07\x1b[?62;4c",
        windows=False)
    assert iterm.name == "iterm2" and iterm.image_protocol() == "iterm2"
    assert iterm.graphics_mode("auto") == "pixel"
    assert iterm.cell_px == (16, 34)                     # Retina: points x scale
    over_ssh = termcaps.detect({"LC_TERMINAL": "iTerm2", "SSH_TTY": "/dev/pts/1"}, b"",
                               windows=False)
    assert over_ssh.name == "iterm2"


def test_foot_and_xterm_as_a_vt340_get_sixel_by_themselves():
    foot = found("foot")
    assert foot.label == "foot 1.16.2" and foot.image_options() == ("sixel",)
    assert foot.graphics_mode("auto") == "pixel" and foot.cell_px == (6, 13)
    assert foot.glyphs == "sextant"
    vt340 = found("xterm-vt340")
    assert vt340.label == "xterm 390" and vt340.sixel and vt340.sixel_colours == 1024
    assert vt340.graphics_mode("auto") == "pixel" and vt340.image_protocol() == "sixel"
    assert vt340.cell_px == (8, 15)
    plain = found("xterm")
    assert not plain.sixel and plain.graphics_mode("auto") == "text"


def test_xterm_cell_size_comes_from_xtsmgraphics_when_the_tty_has_none():
    info = found("xterm-vt340", ioctl=None)
    assert info.cell_px == (8, 15) and "XTSMGRAPHICS" in info.cell_how
    assert info.graphics_mode("auto") == "pixel"


def test_xtsmgraphics_is_asked_only_of_sixel_terminals_without_a_cell_size():
    assert termcaps.wants_xtsm(b"\x1b[?63;1;2;4;6c")
    assert not termcaps.wants_xtsm(b"\x1b[6;17;8t\x1b[?63;1;2;4;6c")
    assert not termcaps.wants_xtsm(b"\x1b[?62;c")


def test_tilix_is_named_with_its_vte_version():
    info = found("tilix")
    assert info.name == "vte" and info.host_app == "Tilix"
    assert info.label == "Tilix (VTE 0.76.0)"
    assert info.graphics_mode("auto") == "text" and not info.image_options()
    assert info.cell_px == (9, 18) and not info.cell_exact           # from 14t / 18t
    assert (info.colours, info.glyphs) == ("truecolor", "sextant")
    assert "draws no pixel images netzilla can use" in info.graphics_reason()
    plain_vte = found("tilix", env={"TILIX_ID": ""})
    assert plain_vte.label.startswith("VTE") or "0.76.0" in plain_vte.label


def test_vte_version_numbers_are_spelled_out():
    assert termcaps.vte_version("7600") == "0.76.0"
    assert termcaps.vte_version("6800") == "0.68.0"
    assert termcaps.vte_version("7402") == "0.74.2"


def test_rxvt_unicode_is_named_from_its_da2_reply():
    info = found("urxvt")
    assert info.name == "urxvt" and info.identified_by == "DA2 reply"
    assert info.colours == "256" and info.glyphs == "quadrant"
    assert info.graphics_mode("auto") == "text"


def test_st_and_alacritty():
    st = found("st")
    assert st.name == "st" and st.colours == "truecolor" and st.glyphs == "quadrant"
    alacritty = found("alacritty")
    assert alacritty.name == "alacritty" and alacritty.glyphs == "sextant"
    assert alacritty.graphics_mode("auto") == "text"


def test_24_bit_colour_is_found_by_asking_when_colorterm_is_missing():
    info = found("xterm")                                # TERM=xterm, no COLORTERM
    assert info.colours == "truecolor" and info.colours_how == "asked it"
    assert info.colour_system("auto") is None             # Textual's own pick stands
    mlterm = found("mlterm", env={"COLORTERM": ""})
    assert mlterm.colours in ("256", "truecolor")


def test_a_terminal_that_draws_sextants_or_dots_wide_is_caught():
    wide_sextant = found("alacritty", replies=b"\x1b[1;3R\x1b[1;2R\x1b[?6c")
    assert wide_sextant.glyphs == "quadrant" and "two cells" in wide_sextant.glyphs_how
    wide_dot = found("alacritty", replies=b"\x1b[1;2R\x1b[1;3R\x1b[?6c")
    assert wide_dot.ambiguous_wide


def test_the_linux_console_gets_half_blocks_16_colours_and_no_questions():
    env = {"TERM": "linux"}
    assert not termcaps.should_probe(env)
    info = termcaps.detect(env, b"", None, windows=False)
    assert info.name == "linux-console" and info.glyphs == "half" and not info.braille
    assert info.colours == "16"
    assert termcaps.should_probe({"TERM": "xterm-256color"})
    assert not termcaps.should_probe({"TERM": "xterm", "NETZILLA_NO_PROBE": "1"})


def test_the_probe_asks_everything_in_one_go_with_da1_last():
    query = termcaps.probe_query()
    for part in (termcaps.XTVERSION_Q, termcaps.DA2_Q, termcaps.KITTY_Q,
                 termcaps.CELL_Q, termcaps.AREA_Q, termcaps.SIZE_Q, termcaps.TCAP_Q,
                 termcaps.RGB_Q, termcaps.ITERM_CELL_Q, termcaps.WIDTH_Q):
        assert part in query
    assert query.endswith(termcaps.DA1_Q)
    # Windows and GNU screen are asked as little as before.
    assert termcaps.probe_query(windows=True) == (termcaps.XTVERSION_Q + termcaps.CELL_Q
                                                  + termcaps.DA1_Q)
    assert termcaps.ITERM_CELL_Q not in termcaps.probe_query(graphics=False)


# ====================================================== choosing and overriding
@pytest.mark.skipif(not hasattr(__import__("os"), "openpty"), reason="needs a pseudo-terminal")
def test_a_terminal_slow_to_give_its_first_answer_is_still_heard():
    # A terminal that has only just opened (netzilla as its command, from a
    # menu) or a busy machine can say nothing for the first 0.35 s; then
    # xterm got text graphs although it draws Sixel. The probe now waits up
    # to a second for the first answer, and the usual time for the rest.
    import os
    import select
    import subprocess
    import sys
    import time

    master, slave = os.openpty()
    child = subprocess.Popen(
        [sys.executable, "-c",
         "import fcntl, termios\n"
         "fcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
         "from netzilla import termcaps\n"
         "print('GOT:' + termcaps.probe(timeout=0.35, graphics=False).hex(), flush=True)\n"],
        stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    os.close(slave)
    seen = b""

    def read_until(done, limit):
        nonlocal seen
        end = time.monotonic() + limit
        while not done() and time.monotonic() < end:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    seen += os.read(master, 4096)
                except OSError:
                    return

    try:
        read_until(lambda: termcaps.DA1_Q.encode() in seen, 30)       # it has asked
        assert seen.endswith(termcaps.DA1_Q.encode())
        time.sleep(0.5)                                                # ... silence
        os.write(master, b"\x1bP>|slowterm(1.0)\x1b\\\x1b[?62;4c")
        read_until(lambda: b"\n" in seen.partition(b"GOT:")[2], 10)
    finally:
        child.wait(timeout=10)
        os.close(master)
    got = bytes.fromhex(seen.partition(b"GOT:")[2].split(b"\r")[0].strip().decode())
    assert got == b"\x1bP>|slowterm(1.0)\x1b\\\x1b[?62;4c"
    assert termcaps.FIRST_ANSWER_WAIT >= 1.0


def test_images_setting_wins_over_auto():
    info = found("konsole")
    assert info.image_protocol("sixel") == "sixel"
    assert info.image_protocol("iterm2") == "iterm2"
    tilix = found("tilix")
    assert tilix.graphics_mode("auto", "sixel") == "pixel"        # forced: try it
    assert "set to Sixel images on SETTINGS" in tilix.graphics_reason("sixel")
    assert tilix.graphics_mode("text", "sixel") == "text"


def test_colour_and_glyph_settings():
    info = found("kitty")
    assert info.colour_system("256") == "256" and info.colour_system("16") == "standard"
    assert info.colour_system("truecolor") == "truecolor"
    assert info.glyph_tier("half") == "half" and info.glyph_tier("auto") == "sextant"
    assert found("urxvt").glyph_tier("auto") == "quadrant"


def test_display_settings_are_saved_and_read_back(tmp_path):
    path = tmp_path / "config.toml"
    config = Config.load(path)
    assert (config.images, config.colours, config.glyphs) == ("auto", "auto", "auto")
    config.images, config.colours, config.glyphs = "iterm2", "256", "quadrant"
    config.save()
    again = Config.load(path)
    assert (again.images, again.colours, again.glyphs) == ("iterm2", "256", "quadrant")
    path.write_text('[display]\nimages = "nonsense"\ncolours = "24-bit"\nglyphs = "octants"\n')
    odd = Config.load(path)
    assert (odd.images, odd.colours, odd.glyphs) == ("auto", "truecolor", "auto")


def test_command_line_options_reach_the_app(monkeypatch, tmp_path):
    from netzilla import app as app_module, cli

    made = {}

    class FakeApp:
        def __init__(self, **kwargs):
            made.update(kwargs)

        def run(self):
            return None

    monkeypatch.setattr(app_module, "NetzillaApp", FakeApp)
    monkeypatch.setattr(termcaps, "startup", lambda allow_probe=True: termcaps.current())
    cli.main(["--config", str(tmp_path / "c.toml"), "--offline", "--images", "kitty-direct",
              "--colors", "256", "--glyphs", "half"])
    assert (made["images"], made["colours"], made["glyphs"]) == ("kitty-direct", "256", "half")


def test_terminal_report_spells_out_the_new_findings(monkeypatch, tmp_path, capsys):
    from netzilla import cli

    info = found("konsole")
    monkeypatch.setattr(termcaps, "startup", lambda allow_probe=True: info)
    cli.main(["--config", str(tmp_path / "c.toml"), "--terminal"])
    out = capsys.readouterr().out
    assert "Konsole 23.08.5" in out
    assert re.search(r"Images it draws\s+kitty images placed directly, Sixel images", out)
    assert re.search(r"Pixel graphs use\s+kitty images placed directly\n", out)
    assert re.search(r"Cell size\s+8 x 17 px — from the terminal \(CSI 16 t\)", out)
    assert re.search(r"Block characters\s+sextants", out)
    assert re.search(r"Colours setting\s+auto", out)
    monkeypatch.setattr(termcaps, "startup", lambda allow_probe=True: found("tilix"))
    cli.main(["--config", str(tmp_path / "c.toml"), "--terminal"])
    assert "(if Pixel is chosen)" in capsys.readouterr().out


# ====================================================== drawing: the overlay's protocols
CELL = (10, 20)


def _picture(cols=12, rows=5):
    from PIL import Image

    image = Image.new("RGB", (cols * CELL[0], rows * CELL[1]), (5, 5, 5))
    for row in range(rows):
        for col in range(cols):
            image.paste((40 + col * 15, 60 + row * 30, 200),
                        (col * CELL[0] + 1, row * CELL[1] + 1,
                         (col + 1) * CELL[0] - 1, (row + 1) * CELL[1] - 1))
    return image


def test_rectangles_cover_the_cells_exactly():
    cells = {(c, r) for c in range(6) for r in range(4)} - {(4, 2), (5, 2), (4, 3), (5, 3)}
    rects = sixel.rectangles(cells)
    covered = {(c, r) for c0, r0, c1, r1 in rects for c in range(c0, c1) for r in range(r0, r1)}
    assert covered == cells and len(rects) == 2
    assert sixel.rectangles({(c, r) for c in range(3) for r in range(3)}) == [(0, 0, 3, 3)]


@needs_pil
def test_iterm2_images_are_pngs_stretched_over_their_cells():
    from PIL import Image

    sixel.set_mode(sixel.ITERM2_MODE)
    image_id = sixel.show(_picture(), 12, 5)
    pic = sixel.picture(image_id)
    cells = {(c, r) for c in range(12) for r in range(5)} - {(c, 4) for c in range(6, 12)}
    out = sixel.Overlay()._sequence(pic, 3, 2, cells)
    images = re.findall(r"\x1b\[(\d+);(\d+)H\x1b\]1337;File=inline=1;size=(\d+);"
                        r"width=(\d+);height=(\d+);preserveAspectRatio=0;doNotMoveCursor=1:"
                        r"([A-Za-z0-9+/=]+)\x07", out)
    assert len(images) == 2
    got = {(int(r), int(c), int(w), int(h)) for r, c, _s, w, h, _d in images}
    assert got == {(3, 4, 12, 4), (7, 4, 6, 1)}            # 1-based row, column
    for _r, _c, size, width, height, data in images:
        png = base64.b64decode(data)
        assert len(png) == int(size)
        picture = Image.open(io.BytesIO(png))
        assert picture.size == (int(width) * CELL[0], int(height) * CELL[1])
    sixel.delete(image_id)


@needs_pil
def test_kitty_direct_sends_a_picture_once_and_places_it_beneath_the_text():
    sixel.set_mode(sixel.KITTY_MODE)
    assert sixel.layered()                                # always beneath the cells
    overlay = sixel.Overlay()
    image_id = sixel.show(_picture(), 12, 5)
    pic = sixel.picture(image_id)
    cells = {(c, r) for c in range(2, 12) for r in range(1, 5)}
    first = overlay._sequence(pic, 0, 10, cells)
    assert first.count("a=t,") == 1 and f"i={image_id}" in first
    place = re.search(r"\x1b\[(\d+);(\d+)H\x1b_Ga=p,i=(\d+),p=1,x=(\d+),y=(\d+),w=(\d+),"
                      r"h=(\d+),c=(\d+),r=(\d+),C=1,z=(-\d+),q=2\x1b\\", first)
    assert place, first[-200:]
    row, col, iid, x, y, w, h, c, r, z = (int(v) for v in place.groups())
    assert (row, col, iid) == (12, 3, image_id)
    assert (x, y, w, h, c, r) == (20, 20, 100, 80, 10, 4)
    assert z < sixel.Z_BELOW_BACKGROUNDS
    again = overlay._sequence(pic, 0, 10, cells)
    assert "a=t," not in again                             # already with the terminal
    z2 = int(re.search(r"z=(-\d+)", again).group(1))
    assert z < z2 < sixel.Z_BELOW_BACKGROUNDS              # the newest on top
    assert overlay.discard(image_id) == f"\x1b_Ga=d,d=I,i={image_id},q=2\x1b\\"
    assert overlay.discard(image_id) == ""
    sixel.delete(image_id)


@needs_pil
def test_kitty_direct_takes_a_covered_picture_off_the_screen():
    sixel.set_mode(sixel.KITTY_MODE)
    overlay = sixel.Overlay()
    image_id = sixel.show(_picture(), 12, 5)
    overlay.uploaded.add(image_id)

    class NoScreen:
        def get_widget_at(self, x, y):
            raise LookupError

    hidden = overlay.draw(NoScreen(), sixel.picture(image_id), 0, 0, 0)
    assert hidden == f"\x1b_Ga=d,d=i,i={image_id},q=2\x1b\\"   # placement, not pixels
    sixel.set_mode(sixel.SIXEL_MODE)
    assert overlay.draw(NoScreen(), sixel.picture(image_id), 0, 0, 0) == ""
    sixel.delete(image_id)


@needs_pil
def test_sixel_pictures_go_out_in_pieces_xterm_will_draw():
    from test_v47 import _decode

    cells = {(c, r) for c in range(150) for r in range(8)}
    tiles = list(sixel.tiles(cells, (8, 15)))
    assert len(tiles) == 2
    assert all((c1 - c0) * 8 <= sixel.SIXEL_MAX_PX for c0, _r0, c1, _r1, _p in tiles)
    assert set().union(*(part for *_box, part in tiles)) == cells
    assert list(sixel.tiles({(0, 0), (1, 1)}, (10, 20))) == [(0, 0, 2, 2, {(0, 0), (1, 1)})]
    # A banner 1200 pixels wide: two Sixel images, side by side.
    from PIL import Image

    image = Image.new("RGB", (150 * 8, 8 * 15), (10, 200, 10))
    image_id = sixel.show(image, 150, 8)
    out = sixel.Overlay()._sequence(sixel.picture(image_id), 0, 1, cells)
    parts = re.findall(r"\x1b\[(\d+);(\d+)H(\x1bP.*?\x1b\\)", out, re.S)
    assert [(int(r), int(c)) for r, c, _s in parts] == [(2, 1), (2, 126)]
    widths = [_decode(s)[0] for _r, _c, s in parts]
    assert widths == [125 * 8, 25 * 8] and max(widths) <= sixel.SIXEL_MAX_PX
    sixel.delete(image_id)


@needs_pil
def test_layered_marker_cells_keep_the_terminals_own_background():
    from textual.filter import ANSIToTruecolor
    from textual._ansi_theme import DEFAULT_TERMINAL_THEME

    from netzilla.render import KeepMarkers

    sixel.set_mode(sixel.SIXEL_MODE, layered=True)
    image_id = sixel.show(_picture(), 12, 5)
    style = sixel.marker_style(image_id, 0, 0)
    assert style.bgcolor is not None and style.bgcolor.is_default
    marker = Segment(sixel.MARKER * 4, style)
    text = Segment("hi", Style(color="red", bgcolor="default"))
    assert sixel.is_marker(marker) and not sixel.is_marker(text)
    from textual.color import Color

    inner = ANSIToTruecolor(DEFAULT_TERMINAL_THEME)
    plain = inner.apply([marker, text], Color(0, 0, 0))
    assert not plain[0].style.bgcolor.is_default        # what Textual would have done
    kept = KeepMarkers(inner).apply([marker, text], Color(0, 0, 0))
    assert kept[0] is marker and kept[1] == plain[1]
    sixel.set_mode(sixel.SIXEL_MODE)
    assert not sixel.marker_style(image_id, 0, 0).bgcolor.is_default
    sixel.delete(image_id)


def test_pixels_switches_the_overlay_between_its_protocols():
    pixels.use(pixels.KITTY_DIRECT)
    assert pixels.overlaid() and sixel.mode() == sixel.KITTY_MODE and sixel.layered()
    pixels.use(pixels.ITERM2, layered=True, registers=4096)
    assert sixel.mode() == sixel.ITERM2_MODE and sixel.layered()
    pixels.use(pixels.SIXEL, registers=16)
    assert sixel.mode() == sixel.SIXEL_MODE and not sixel.layered()
    assert sixel._registers == 15
    pixels.use(pixels.KITTY)
    assert not pixels.overlaid() and sixel.mode() == sixel.SIXEL_MODE
    pixels.use(pixels.SIXEL)
    assert sixel._registers == sixel.MAX_COLOURS              # not reported: all 255


# ====================================================== glyphs and colours
def test_glyph_filters_swap_what_a_terminal_cannot_draw():
    from netzilla.render import GlyphFilter

    assert GlyphFilter.for_tier("sextant", True) is None
    quadrant = GlyphFilter.for_tier("quadrant", True)
    sextants = "".join(chr(c) for c in range(0x1FB00, 0x1FB3C))
    swapped = sextants.translate(quadrant.table)
    assert all(not 0x1FB00 <= ord(ch) <= 0x1FB3B for ch in swapped)
    assert "⣿" == "⣿".translate(quadrant.table)              # braille stays
    half = GlyphFilter.for_tier("half", False)
    out = (sextants + "▘▝▖▗▚▞⣿⠁╭╮").translate(half.table)
    assert set(out) <= set(" ▀▄█▌▐░▒▓┌┐└┘─│" + "".join(chr(c) for c in range(32, 127)))
    segments = half.apply([Segment("a▚b", Style()), Segment("\x1b[?25l", None, [])], None)
    assert segments[0].text[0] == "a" and segments[0].text[1] != "▚"


def test_banner_art_uses_only_the_tiers_characters():
    from netzilla.graphics import banner
    from netzilla.screens.dashboard import BANNER, text_banner
    from netzilla.themes import get_palette

    palette = get_palette("phosphor-green")
    scheme = banner.colours(palette)
    allowed = {
        "sextant": None,
        "quadrant": set(" ▘▝▀▖▌▞▛▗▚▐▜▄▙▟█"),
        "half": set(" ▀▄█"),
    }
    for tier, chars in allowed.items():
        rows = banner.cells("beast", 30, 8, scheme, tier=tier)
        text = "".join(char for row in rows for char, _colour, _bg in row)
        if chars is None:
            assert any(0x1FB00 <= ord(ch) <= 0x1FB3B for ch in text)
        else:
            assert set(text) <= chars, (tier, set(text) - chars)
    art = text_banner(BANNER.splitlines(), 30, palette, tier="half").plain
    assert not any(0x1FB00 <= ord(ch) <= 0x1FB3B for ch in art)


def test_long_colour_sequences_are_cut_for_mlterm():
    from netzilla.render import split_sgr

    bold_rgb = "\x1b[1;38;2;0;255;0;48;2;0;20;0mX"
    assert split_sgr(bold_rgb) == "\x1b[1;38;2;0;255;0m\x1b[48;2;0;20;0mX"
    short = "\x1b[38;5;46;48;5;22;1mY\x1b[0m"
    assert split_sgr(short) == short and split_sgr("plain") == "plain"
    many = "\x1b[1;2;3;4;5;7;9;38;2;1;2;3;48;2;4;5;6mW"
    cut = split_sgr(many)
    assert all(len(p.split(";")) <= 10 for p in re.findall(r"\x1b\[([0-9;]*)m", cut))
    assert cut.replace("m\x1b[", ";") == many                 # same attributes, in order
    assert found("mlterm").sgr_limit == 10 and found("kitty").sgr_limit == 0


# ====================================================== in netzilla
def test_netzilla_cuts_its_frames_for_mlterm(tmp_path, monkeypatch):
    from netzilla.app import _with_sixels

    monkeypatch.setattr(termcaps, "_CURRENT", found("mlterm"))

    async def script(app, pilot):
        update = app.screen._compositor.render_update(full=True)
        plain = update.render_segments(app.console)
        cut = _with_sixels(app.screen, update, False, app.terminal.sgr_limit)
        return plain, cut.render_segments(app.console)

    plain, cut = _run(_app(tmp_path, colours="truecolor"), script)
    counts = lambda text: [len(p.split(";")) for p in re.findall(r"\x1b\[([0-9;]*)m", text)]
    assert max(counts(plain)) > 10 and max(counts(cut)) <= 10
    strip = lambda text: re.sub(r"\x1b\[[0-9;]*m", "", text)
    assert strip(plain) == strip(cut)


def test_settings_offers_images_colours_and_glyphs(tmp_path):
    from textual.widgets import Select

    async def script(app, pilot):
        await pilot.press("f2")
        await pilot.pause(0.3)
        pane = app._active_pane()
        selects = {sid: pane.query_one(f"#{sid}", Select)
                   for sid in ("images-select", "colours-select", "glyphs-select")}
        bottom = pane.query_one("#settings-status").region.bottom
        selects["colours-select"].value = "256"
        selects["glyphs-select"].value = "quadrant"
        await pilot.pause(0.3)
        return {k: v.region for k, v in selects.items()}, bottom, app.colours_now, \
            app.glyph_tier, app.console.color_system

    regions, bottom, colours, tier, system = _run(_app(tmp_path), script)
    assert all(r.height > 0 for r in regions.values())
    assert len({r.y for r in regions.values()}) == 1           # side by side
    assert bottom <= 49                                         # SETTINGS still fits 160 x 50
    assert (colours, tier, system) == ("256", "quadrant", "256")
    saved = Config.load(tmp_path / "config.toml")
    assert (saved.colours, saved.glyphs) == ("256", "quadrant")


def test_overrides_from_the_command_line_are_not_saved(tmp_path):
    async def script(app, pilot):
        return app.colours_now, app.glyph_tier, app.images_setting, app.braille

    colours, tier, images, braille = _run(
        _app(tmp_path, colours="16", glyphs="half", images="sixel"), script)
    assert (colours, tier, images, braille) == ("16", "half", "sixel", False)
    assert not (tmp_path / "config.toml").exists() or \
        Config.load(tmp_path / "config.toml").colours == "auto"


def test_the_glyph_setting_puts_a_filter_on_every_line(tmp_path):
    from netzilla.render import GlyphFilter

    async def script(app, pilot):
        before = [f for f in app.get_line_filters() if isinstance(f, GlyphFilter)]
        app.set_glyphs("half")
        await pilot.pause(0.2)
        after = [f for f in app.get_line_filters() if isinstance(f, GlyphFilter)]
        screen = "".join(seg.text for strip in app.screen._compositor.render_update(
            full=True).strips for part in strip if part is not None
            for seg in app.get_line_filters()[-1].apply(list(part), None))
        app.set_glyphs("auto")
        return before, after, screen

    before, after, screen = _run(_app(tmp_path), script)
    assert not before and len(after) == 1
    assert not any(0x1FB00 <= ord(ch) <= 0x1FB3B for ch in screen)


def test_the_command_palette_offers_every_display_choice(tmp_path):
    async def script(app, pilot):
        return [c.title for c in app.get_system_commands(app.screen)]

    titles = _run(_app(tmp_path), script)
    for title in ("Images: auto", "Images: kitty-direct", "Images: iterm2", "Images: sixel",
                  "Colours: 256", "Colours: 16", "Glyphs: quadrant", "Glyphs: half"):
        assert title in titles, title


def test_dash_says_how_this_terminal_is_drawn_and_still_fits(tmp_path, monkeypatch):
    from netzilla.screens.dashboard import DashboardPane

    monkeypatch.setattr(termcaps, "_CURRENT", found("urxvt"))

    async def script(app, pilot):
        pane = app.query(DashboardPane).first()
        text = "\n".join(_screen_text(app))
        rows = {name: pane.query_one(f"#{name}").region
                for name in ("dash-row-1", "dash-row-2", "dash-row-3")}
        return text, rows, app.screen.size.height

    text, rows, height = _run(_app(tmp_path, colours="256"), script)
    assert re.search(r"GRAPHS\s+TEXT\s+\(auto\) · quadrants", text)
    assert re.search(r"COLOUR\s+256 colours · cell 6 × 13 px", text)
    assert "rxvt-unicode draws no" in text                     # the Why, wrapped
    assert all(r.bottom <= height - 1 for r in rows.values()), rows


def test_f_keys_leave_a_tab_whose_button_has_the_focus(tmp_path):
    from textual.widgets import Button, TabbedContent

    async def script(app, pilot):
        await app.action_show_tab("int")
        await pilot.pause(0.5)
        button = next(b for b in app.query(Button) if str(b.label) == "TOOL CHECK")
        button.focus()
        await pilot.pause(0.2)
        await pilot.press("f1")
        await pilot.pause(0.5)
        first = app.query_one("#tabs", TabbedContent).active
        await pilot.press("f2")
        await pilot.pause(0.5)
        return first, app.query_one("#tabs", TabbedContent).active

    assert _run(_app(tmp_path), script) == ("dashboard", "settings")


def test_settings_opened_first_says_how_graphs_are_really_drawn(tmp_path, monkeypatch):
    # Built before graphics were decided (--tab settings), SETTINGS said
    # "graphs drawn as TEXT" in kitty; it is told then, and at every change.
    from netzilla.app import NetzillaApp

    monkeypatch.setattr(termcaps, "_CURRENT", found("kitty"))
    monkeypatch.setattr(NetzillaApp, "_pixel_blocker", lambda self: "")

    async def script(app, pilot):
        note = app.query_one("#graphics-note")
        first = str(note.render()), "\n".join(_screen_text(app))
        app.set_graphics("text", persist=False)                # as the command palette does
        await pilot.pause(0.2)
        return app.graphics_mode, first, (str(note.render()), "\n".join(_screen_text(app)))

    mode, (note, screen), (note_after, screen_after) = _run(
        _app(tmp_path, start_tab="settings"), script)
    assert mode == "text"
    assert note.startswith("Terminal: kitty 0.32.2 · graphs drawn as PIXEL with kitty images")
    assert re.search(r"NETZILLA\s+" + re.escape(__version__) + r" · kitty 0\.32\.2 · pixel graphs", screen)
    assert "graphs drawn as TEXT" in note_after and note_after.endswith("Set to Text on SETTINGS.")
    assert re.search(r"NETZILLA\s+" + re.escape(__version__) + r" · kitty 0\.32\.2 · text graphs", screen_after)


def _screen_text(app) -> list[str]:
    from rich.console import Console

    console = Console(width=app.size.width, height=app.size.height, file=io.StringIO(),
                      force_terminal=True, color_system=None, record=True)
    console.print(app.screen._compositor.render_update(
        full=True, screen_stack=app._background_screens))
    text = "".join(seg.text for seg in console._record_buffer if not seg.control)
    return text.split("\n")[: app.size.height]
