"""Tests for netzilla 4.9.5: a credits list for everything netzilla uses.

  * credits.py is the one list: SETTINGS -> CREDITS (and Ctrl+P "Credits")
    shows it in the active theme, `netzilla --credits` prints it, it ends
    `netzilla --licenses` and netzilla.exe's THIRD-PARTY-NOTICES.txt, and
    README.txt section 11 and README.md carry every entry
  * nothing is left out: every web service named in netzilla's code, and
    every library pip installs with it, has an entry (the build script now
    follows the extras a requirement asks for, so Textual's linkify-it-py
    is counted too)
  * IP LOOKUP credits DB-IP wherever IPLogs' network data shows (CC BY 4.0)
  * NTP DRIFT asks Cloudflare's time service by default, not pool.ntp.org
    (the NTP Pool asks software not to use it by default)

Nothing here touches the network: HTTP is answered by a mock transport and
the NTP query is replaced. No real key is used or printed.
"""

from __future__ import annotations

import asyncio
import importlib.util
import pathlib
import re

import httpx
import pytest
from rich.console import Console

from netzilla import __version__, clipboard, credits

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "netzilla"
NVD_NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
DBIP = "IP Geolocation by DB-IP"

# Hosts in the code that are not services netzilla takes answers from:
# examples, references in comments, help-card targets and link-outs.
NOT_A_SOURCE = {
    "www.example.com", "example.com", "bad.example",   # examples
    "github.com",                                      # the User-Agent's pointer
    "sw.kovidgoyal.net",                               # kitty's protocol spec
    "bgp.he.net",                                      # AS numbers link out to it
    "www.google.com", "testsafebrowsing.appspot.com",  # help-card targets
    "www.linkedin.com",                                # a docstring example
}


# ------------------------------------------------------------- harness
def _app(tmp_path, **kwargs):
    from netzilla.app import NetzillaApp

    kwargs.setdefault("offline", True)
    return NetzillaApp(config_path=tmp_path / "config.toml", **kwargs)


def _run(app, script, size=(160, 50)):
    async def go():
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            return await script(app, pilot)

    return asyncio.run(go())


def _flat(text: str) -> str:
    return " ".join(text.replace("│", " ").split())


def _build_module():
    spec = importlib.util.spec_from_file_location("build_exe_495",
                                                  ROOT / "packaging" / "build_exe.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    return build


def _render(renderable, width: int) -> str:
    console = Console(width=width, record=True, color_system=None, file=open("/dev/null", "w"))
    console.print(renderable)
    return console.export_text()


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _section(text: str, start: str, end: str) -> str:
    return text.split(start, 1)[1].split(end, 1)[0]


# ----------------------------------------------------------- version
def test_version_is_495():
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    assert __version__ == "4.9.5"
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == __version__


def test_docs_name_495():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    assert " netzilla 4.9.5\n" in readme_txt
    assert " 4.9.5 — a credits list for everything netzilla uses." in readme_txt
    assert readme_txt.count("tar -xzf netzilla-4.9.5.tar.gz") == 4
    assert "netzilla-4.9.4.tar.gz" not in readme_txt
    assert "(any 1.x, 2.x, 3.x or 4.x -> 4.9.5)" in readme_txt
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Version 4.9.5." in readme_md and "**4.9.5**" in readme_md
    assert "netzilla-4.9.5.tar.gz" in readme_md
    friend = (ROOT / "INSTALL-FOR-FRIEND.txt").read_text(encoding="utf-8")
    assert "Installing netzilla 4.9.5" in friend
    assert friend.count("netzilla-4.9.5-friend.tar.gz") == 4
    assert "4.9.4" not in friend


def test_docs_test_counts_agree():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    this = _section(readme_txt, " 4.9.5 — ", " 4.9.4 — ")
    entry = re.search(r"\n     (\d+) tests \((\d+) new\)\.", this)
    assert entry, "4.9.5's entry gives its test count"
    total = entry.group(1)
    assert f" {total} checks, about six minutes," in readme_txt
    assert f"\n{total} tests, all offline:" in readme_md
    assert "@@" not in readme_txt and "@@" not in readme_md


# ------------------------------------------------------------ the list
def test_every_entry_is_complete_and_unique():
    names = [credit.name for credit in credits.all_credits()]
    assert len(names) == len(set(names))
    assert [section.title for section in credits.SECTIONS] == [
        "DATA THAT COMES WITH NETZILLA", "ONLINE SERVICES", "LIBRARIES",
        "TOOLS IT RUNS, IF YOU HAVE THEM"]
    for credit in credits.all_credits():
        assert credit.name and credit.used_for and credit.terms, credit
        assert not credit.link or credit.link.startswith("https://"), credit
        assert all(host == host.lower() for host in credit.hosts), credit
    services = next(s for s in credits.SECTIONS if s.title == "ONLINE SERVICES")
    assert [c.name.lower() for c in services.credits] == sorted(
        c.name.lower() for c in services.credits), "services are in A-Z order"


def test_every_web_service_in_the_code_has_a_credit():
    """A host netzilla asks (or names as a source) with no credit fails here."""
    covered = credits.covered_hosts()
    missing = {}
    for path in SRC.rglob("*.py"):
        if path.name == "credits.py":
            continue
        for host in re.findall(r"https?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)",
                               path.read_text(encoding="utf-8")):
            host = host.lower().rstrip(".")
            if host and host not in covered and host not in NOT_A_SOURCE:
                missing.setdefault(host, path.relative_to(ROOT).as_posix())
    assert not missing, missing


def test_services_reached_without_a_url_have_credits_too():
    from netzilla.local import cymru, dns_whois, ntp

    covered = credits.covered_hosts()
    assert ntp.DEFAULT_SERVER in covered
    assert "asn.cymru.com" in covered and "asn.cymru.com" in pathlib.Path(
        cymru.__file__).read_text(encoding="utf-8")
    assert "whois.iana.org" in covered and "whois.iana.org" in pathlib.Path(
        dns_whois.__file__).read_text(encoding="utf-8")


def test_every_library_pip_installs_has_a_credit():
    build = _build_module()
    covered = {_canonical(name) for name in credits.covered_dists()}
    missing = [d.metadata["Name"] for d in build.runtime_distributions()
               if _canonical(d.metadata["Name"]) != "netzilla"
               and _canonical(d.metadata["Name"]) not in covered]
    assert not missing, missing
    # What pyproject.toml asks for, on every system and Python, optional too.
    for needed in ("textual", "httpx", "pillow", "bleak", "tomli", "speedtest-cli",
                   "dbus-fast", "winrt-runtime", "pyobjc-core", "exceptiongroup",
                   "async-timeout", "linkify-it-py"):
        assert needed in covered, needed


def test_runtime_distributions_follow_the_extras_a_requirement_asks_for():
    from importlib import metadata

    build = _build_module()
    textual = metadata.requires("textual") or []
    if not any(spec.startswith("markdown-it-py[linkify]") for spec in textual):
        pytest.skip("this Textual does not ask for markdown-it-py[linkify]")
    try:
        metadata.distribution("linkify-it-py")
    except metadata.PackageNotFoundError:
        pytest.skip("linkify-it-py is not installed here")
    names = {_canonical(d.metadata["Name"]) for d in build.runtime_distributions()}
    assert "linkify-it-py" in names
    for build_only in ("pytest", "pip", "pyflakes", "setuptools", "pluggy"):
        assert build_only not in names, build_only


# ------------------------------------------------------- shown as text
def test_credits_text_carries_every_entry():
    flat = _flat(credits.text())
    for credit in credits.all_credits():
        for part in (credit.name, credit.used_for, credit.terms, credit.link):
            assert _flat(part) in flat, part
    for line in credits.text(width=78, indent=" ").splitlines():
        assert len(line) <= 78, line
    for line in credits.text().splitlines():
        assert len(line) <= 79 or line.strip().startswith("https://"), line


def test_credits_flag_prints_the_list(capsys):
    from netzilla import cli

    assert cli.main(["--credits"]) == 0
    out = capsys.readouterr().out
    assert out == credits.text()
    assert "DATA THAT COMES WITH NETZILLA" in out and "TOOLS IT RUNS" in out
    assert "https://db-ip.com" in out and "https://www.team-cymru.com/ip-asn-mapping" in out
    assert "--credits" in cli.build_parser().format_help()
    assert "netzilla --credits" in (cli.__doc__ or "")


def test_licenses_flag_ends_with_the_credits(capsys):
    from netzilla import cli

    assert cli.main(["--licenses"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("netzilla's licence")
    assert "Nordic Semiconductor ASA" in out and NVD_NOTICE in out
    head, tail = out.split("netzilla's credits\n==================\n\n", 1)
    assert tail == credits.text()
    assert "netzilla --credits" in head


def test_notices_file_names_dbip_and_points_to_the_credits():
    notices = (SRC / "data" / "THIRD-PARTY-NOTICES.txt").read_text(encoding="utf-8")
    flat = _flat(notices)
    assert "IP Geolocation by DB-IP: https://db-ip.com" in flat
    assert "Creative Commons Attribution 4.0 International License" in flat
    assert "`netzilla --credits`" in notices
    assert "Also asked, each under its own terms:" not in notices


def test_exe_notices_carry_the_credits():
    build = _build_module()
    assert build.credits_text() == credits.text()
    text = build.third_party_notices("4.9.5")
    assert "netzilla's credits\n==================\n\n" + credits.text().rstrip() in text
    assert text.index("netzilla's credits") < text.index("3. WHAT IS BUILT INTO NETZILLA.EXE")


def test_readmes_carry_every_credit():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    eleven = _flat(_section(readme_txt, " 11. LICENCES AND CREDITS", "=" * 79))
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    md_credits = _section(readme_md, "## License and credits", "</details>")
    for credit in credits.all_credits():
        for part in (credit.name, credit.used_for, credit.terms, credit.link):
            assert _flat(part) in eleven, part
        shown = f"[{credit.name}]({credit.link})" if credit.link else credit.name
        assert f"| {shown} | {credit.used_for} | {credit.terms} |" in md_credits, credit.name
    assert credits.text(width=78, indent=" ") in readme_txt
    assert credits.markdown() in readme_md
    # GitHub renders the tables inside <details> only after a blank line.
    assert "</summary>\n\n" in md_credits
    assert DBIP in readme_md and DBIP in readme_txt


def test_docs_list_the_free_tiers_that_are_not_for_work():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    for text in (_flat(readme_txt), _flat(readme_md)):
        for name in ("AbuseIPDB's free plans", "RIPEstat", "MAC Vendors",
                     "VirusTotal's public API", "Shodan InternetDB"):
            assert name in text, name
    assert "GreyNoise's free account also allows internal business use" in _flat(readme_txt)


# ------------------------------------------------------------ in the app
def test_credits_render_in_every_theme_and_width():
    from netzilla.themes import PALETTES

    for name, palette in PALETTES.items():
        for width in (60, 100, 146):
            text = _flat(_render(credits.renderable(palette), width))
            assert "DATA THAT COMES WITH NETZILLA" in text, (name, width)
            assert "TOOLS IT RUNS, IF YOU HAVE THEM" in text, (name, width)
    # Wide enough that no cell wraps: every entry, whole.
    text = _flat(_render(credits.renderable(PALETTES["phosphor-green"]), 600))
    for credit in credits.all_credits():
        for part in (credit.name, credit.used_for, credit.terms, credit.link):
            assert _flat(part) in text, part
    assert NVD_NOTICE in text and DBIP in text


def test_settings_credits_button_opens_the_list(tmp_path):
    from netzilla.screens.credits_view import CreditsScreen

    async def script(app, pilot):
        await app.action_show_tab("settings")
        await pilot.pause(0.3)
        row = app.query_one(".settings-actions")
        labels = [str(button.label) for button in row.children]
        assert labels == ["SAVE SETTINGS", "TEST KEYS", "SHOW / HIDE KEYS",
                          "CLEAR CACHE", "CREDITS"]
        # Five buttons, five columns: one row, lined up.
        assert row.styles.grid_size_columns == 5
        tops = {button.region.y for button in row.children}
        assert len(tops) == 1, tops
        await pilot.click("#act-credits")
        await pilot.pause(0.3)
        assert isinstance(app.screen, CreditsScreen)
        shown = _flat(_render(app.screen.query_one("#credits-body").content, 600))
        box = app.screen.query_one("#credits-box")
        assert box.border_title == "CREDITS"
        assert box.region.width <= 150 and box.region.height <= 50
        assert app.screen.focused is app.screen.query_one("#credits-scroll")
        await pilot.press("pagedown")
        await pilot.pause(0.1)
        assert app.screen.query_one("#credits-scroll").scroll_y > 0
        await pilot.press("escape")
        await pilot.pause(0.2)
        assert not isinstance(app.screen, CreditsScreen)
        return shown

    shown = _run(_app(tmp_path), script)
    assert "DATA THAT COMES WITH NETZILLA" in shown and NVD_NOTICE in shown
    assert DBIP in shown and "LIBRARIES" in shown


def test_credits_close_button_and_palette_command(tmp_path):
    from netzilla.screens.credits_view import CreditsScreen

    async def script(app, pilot):
        commands = {command.title: command for command in app.get_system_commands(app.screen)}
        assert "Credits" in commands
        commands["Credits"].callback()
        await pilot.pause(0.3)
        assert isinstance(app.screen, CreditsScreen)
        # A second request while it is open does not stack another copy.
        app.action_show_credits()
        await pilot.pause(0.1)
        assert sum(isinstance(s, CreditsScreen) for s in app.screen_stack) == 1
        await pilot.click("#credits-close")
        await pilot.pause(0.2)
        assert not isinstance(app.screen, CreditsScreen)

    _run(_app(tmp_path), script)


def test_credits_follow_a_theme_change(tmp_path):
    from netzilla.screens.credits_view import CreditsScreen
    from netzilla.themes import get_palette

    seen = []

    async def script(app, pilot):
        app.action_show_credits()
        await pilot.pause(0.3)
        screen = app.screen
        assert isinstance(screen, CreditsScreen)
        calls = []
        real = screen.repaint
        screen.repaint = lambda: (calls.append(app.palette.name), real())
        app.apply_theme("amber-phosphor", persist=False)
        await pilot.pause(0.1)
        seen.extend(calls)
        body = screen.query_one("#credits-body")
        rendered = body.render()
        return rendered

    _run(_app(tmp_path), script)
    assert seen == ["amber-phosphor"]
    assert get_palette("amber-phosphor").name == "amber-phosphor"


def test_credits_fit_a_small_terminal(tmp_path):
    from netzilla.screens.credits_view import CreditsScreen

    async def script(app, pilot):
        app.action_show_credits()
        await pilot.pause(0.3)
        assert isinstance(app.screen, CreditsScreen)
        close = app.screen.query_one("#credits-close")
        assert close.region.height > 0 and close.region.bottom <= 24

    _run(_app(tmp_path), script, size=(80, 24))


# ----------------------------------------------------------- IP LOOKUP
IPLOGS_ANSWER = {
    "verdict": "clean", "confidence": 0.9, "score": 0.1, "is_vpn": False,
    "ip_info": {"asn": "AS64500", "org": "Example Networks", "type": "residential"},
    "signals": [],
}


def test_iplogs_summary_credits_dbip_when_it_shows_network_data():
    from netzilla.clients import iplogs

    rows = dict(iplogs.summarise(IPLOGS_ANSWER))
    assert rows["ASN / Org"] == "AS64500 Example Networks"
    assert rows["Network data"] == iplogs.DBIP_CREDIT
    assert DBIP in iplogs.DBIP_CREDIT and "db-ip.com" in iplogs.DBIP_CREDIT
    bare = dict(iplogs.summarise({"verdict": "clean"}))
    assert "Network data" not in bare
    # An odd shape never crashes the panel.
    odd = dict(iplogs.summarise({"verdict": "clean", "ip_info": ["not", "a", "dict"]}))
    assert odd["ASN / Org"] == "" and "Network data" not in odd


def test_ip_lookup_shows_the_dbip_credit(tmp_path, monkeypatch):
    from netzilla import services as services_mod

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "iplogs.com":
            return httpx.Response(200, json=IPLOGS_ANSWER)
        if request.url.host == "ip-api.com":
            return httpx.Response(200, json={"status": "success", "query": "192.0.2.10",
                                             "country": "Testland", "as": "AS64500"})
        return httpx.Response(404, json={})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def fake_client(self):
        return client

    monkeypatch.setattr(services_mod.Services, "client", fake_client)

    async def script(app, pilot):
        await app.action_show_tab("ip")
        await pilot.pause()
        pane = app._active_pane()
        pane.set_field("ip", "192.0.2.10")
        pane.dispatch("full")
        loop = asyncio.get_running_loop()
        end = loop.time() + 15
        while loop.time() < end:
            await pilot.pause(0.05)
            if not [w for w in app.workers if w.is_running and w.node is pane]:
                break
        await pilot.pause()
        return clipboard.pane_text(pane)

    text = _flat(_run(_app(tmp_path, offline=False), script))
    assert "ANONYMISATION CHECK — IPLOGS" in text.upper()
    assert "NETWORK DATA" in text and DBIP in text and "db-ip.com" in text


# ---------------------------------------------------------------- NTP
def test_ntp_check_asks_cloudflare_unless_told_otherwise(tmp_path, monkeypatch):
    from netzilla import help as help_mod
    from netzilla.local import ntp

    assert ntp.DEFAULT_SERVER == "time.cloudflare.com"
    asked = []

    def fake_check(server, timeout=5.0):
        asked.append(server)
        return {"server": server, "offset_ms": 1.5, "delay_ms": 10.0, "stratum": 3,
                "ref_id": "TEST", "server_time": "2026-12-06T12:00:00Z"}

    monkeypatch.setattr(ntp, "check", fake_check)

    async def script(app, pilot):
        await app.action_show_tab("diag")
        await pilot.pause()
        pane = app._active_pane()
        for value in ("", "1.1.1.1", "time.nist.gov"):
            pane.set_field("host", value)
            pane.dispatch("ntp")
            loop = asyncio.get_running_loop()
            end = loop.time() + 10
            while loop.time() < end:
                await pilot.pause(0.05)
                if not [w for w in app.workers if w.is_running and w.node is pane]:
                    break

    _run(_app(tmp_path), script)
    assert asked == ["time.cloudflare.com", "time.cloudflare.com", "time.nist.gov"]
    card = help_mod.get_help("DiagnosticsPane", "ntp")
    assert "time.cloudflare.com" in card.usage and "pool.ntp.org" not in card.usage
    assert card.targets[0] == "time.cloudflare.com"
