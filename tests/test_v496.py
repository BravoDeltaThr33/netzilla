"""Tests for netzilla 4.9.6: work mode, a question before VirusTotal, URLhaus
step by step, and a new skyline.

  * work mode (workmode.py) turns off the free services whose terms are for
    personal or non-commercial use only: IP-API, VirusTotal, AbuseIPDB,
    abuse.ch's URLhaus (your snapshot too), ThreatFox and MalwareBazaar,
    Shodan InternetDB, RIPEstat, MAC Vendors, Qualys SSL Labs and Ookla.
    Nothing is sent to them, nothing cached from them is shown, and the tabs
    say "off in work mode" where they would have answered. SETTINGS, the
    command palette and --work-mode switch it; the header and DASH show it.
    GreyNoise, Feodo Tracker, SSLBL and Cloudflare's speed test stay on
  * Team Cymru over DNS stands in where it can: BGP/ASN, DISCOVERY's HOST
    PROFILE and FLOW's TOP TALKERS
  * THREAT's SUBMIT URL TO VT asks first and repeats the warning; CANCEL has
    the focus, so Enter or Esc out of habit sends nothing
  * how to add URLhaus, step by step: URLHAUS SNAPSHOT, README.txt, README.md
  * DASH's skyline is a new picture (data/skyline.png); tokyo.png is gone

Nothing here touches the network: every HTTP client is a mock that records
what it is asked (the tests expect nothing), the apps run offline, dig is
never run (Team Cymru's lookups are replaced), and no real key is used.
"""

from __future__ import annotations

import asyncio
import io
import pathlib
import re
import struct
from types import SimpleNamespace

import httpx
import pytest
from rich.console import Console

from netzilla import __version__, clipboard, workmode

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "netzilla"
DATA = SRC / "data"

BLOCKED_SOURCES = {
    "ip-api", "virustotal", "abuseipdb", "abuseipdb-block", "urlhaus", "threatfox",
    "malwarebazaar", "shodan-idb", "ripestat", "macvendors", "ssllabs", "ookla",
}
KEY_ENV = ("NETZILLA_ABUSEIPDB_API_KEY", "NETZILLA_VIRUSTOTAL_API_KEY",
           "NETZILLA_GREYNOISE_API_KEY", "NETZILLA_ABUSECH_AUTH_KEY",
           "NETZILLA_NVD_API_KEY")
FAKE_KEY = "fake-key-for-tests-only"

CSV_EXPORT = """\
################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
# Last updated: 2026-12-06 03:55:02 (UTC)                      #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3919052","2026-12-05 21:14:40","https://bad.example/x.exe","offline","None","malware_download","None","https://urlhaus.abuse.ch/url/3919052/","anonymous"
"""


# ------------------------------------------------------------- harness
@pytest.fixture
def asked(monkeypatch):
    """Every request any Services instance sends; the tests expect none."""
    from netzilla import services as services_mod

    calls: list[str] = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(500, json={})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def fake_client(self):
        return client

    monkeypatch.setattr(services_mod.Services, "client", fake_client)
    return calls


@pytest.fixture
def no_env_keys(monkeypatch):
    for name in KEY_ENV:
        monkeypatch.delenv(name, raising=False)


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


async def _settle(app, pilot, pane, limit=15.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + limit
    while loop.time() < end:
        await pilot.pause(0.05)
        if not [w for w in app.workers if w.is_running and w.node is pane]:
            break
    await pilot.pause()


async def _press(app, pilot, tab, action, **fields):
    await app.action_show_tab(tab)
    await pilot.pause()
    pane = app._active_pane()
    for key, value in fields.items():
        pane.set_field(key, value)
    pane.dispatch(action)
    await _settle(app, pilot, pane)
    return clipboard.pane_text(pane)


async def _until(pilot, test, limit=10.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + limit
    while loop.time() < end and not test():
        await pilot.pause(0.05)
    return test()


def _flat(text: str) -> str:
    """The words on screen, with panel side borders taken out, so a phrase
    that wraps inside a panel still reads as one."""
    return " ".join(text.replace("│", " ").split())


def _render(renderable, width: int = 160) -> str:
    console = Console(width=width, record=True, color_system=None, file=io.StringIO())
    console.print(renderable)
    return console.export_text()


def _section(text: str, start: str, end: str) -> str:
    return text.split(start, 1)[1].split(end, 1)[0]


def _services(tmp_path, **kwargs):
    from netzilla.config import Config
    from netzilla.services import Services

    return Services(Config.load(tmp_path / "config.toml"), **kwargs)


def _own_snapshot_path(tmp_path, monkeypatch):
    from netzilla.local import urlhaus_offline

    path = tmp_path / "own" / "urlhaus.csv.gz"
    monkeypatch.setattr(urlhaus_offline, "user_snapshot_path", lambda: path)
    urlhaus_offline.reload()
    return path


def _fake_cymru(monkeypatch, calls=None):
    """Team Cymru's DNS answers for 1.1.1.1 / AS13335, without running dig."""
    from netzilla.local import cymru

    async def lookup_ip(ip):
        if calls is not None:
            calls.append(("ip", ip))
        return {"asns": [13335], "prefix": "1.1.1.0/24", "country": "AU",
                "registry": "apnic", "allocated": "2011-08-11"}, ""

    async def lookup_asn(asn):
        if calls is not None:
            calls.append(("asn", asn))
        return {"asn": str(asn), "country": "US", "registry": "arin",
                "allocated": "2010-07-14", "holder": "CLOUDFLARENET, US"}, ""

    monkeypatch.setattr(cymru, "lookup_ip", lookup_ip)
    monkeypatch.setattr(cymru, "lookup_asn", lookup_asn)


# ----------------------------------------------------------- version
def test_version_is_496():
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    assert __version__ == "4.9.6"
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == __version__


def test_docs_name_496():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    assert " netzilla 4.9.6\n" in readme_txt
    assert " 4.9.6 — work mode, a question before VirusTotal, URLhaus step by step," in readme_txt
    assert readme_txt.count("tar -xzf netzilla-4.9.6.tar.gz") == 4
    assert "netzilla-4.9.5.tar.gz" not in readme_txt
    assert "(any 1.x, 2.x, 3.x or 4.x -> 4.9.6)" in readme_txt
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Version 4.9.6." in readme_md and "**4.9.6**" in readme_md
    assert "netzilla-4.9.6.tar.gz" in readme_md
    friend = (ROOT / "INSTALL-FOR-FRIEND.txt").read_text(encoding="utf-8")
    assert "Installing netzilla 4.9.6" in friend
    assert friend.count("netzilla-4.9.6-friend.tar.gz") == 4
    assert "4.9.5" not in friend
    assert "work mode on SETTINGS (F2)" in _flat(friend)


def test_docs_test_counts_agree():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    this = _section(readme_txt, " 4.9.6 — ", " 4.9.5 — ")
    entry = re.search(r"\n     (\d+) tests \((\d+) new\)\.", this)
    assert entry, "4.9.6's entry gives its test count"
    total, new = entry.groups()
    assert int(new) == len(re.findall(r"^def test_", pathlib.Path(__file__).read_text(
        encoding="utf-8"), flags=re.M))
    assert f" {total} checks, about six minutes," in readme_txt
    assert f"\n{total} tests, all offline:" in readme_md
    assert "@@" not in readme_txt and "@@" not in readme_md


# ------------------------------------------------------- what it covers
def test_work_mode_covers_the_services_asked_for():
    names = [service.name for service in workmode.SERVICES]
    assert names == ["IP-API", "VirusTotal", "AbuseIPDB",
                     "URLhaus, ThreatFox and MalwareBazaar (abuse.ch)",
                     "Shodan InternetDB", "RIPEstat", "MAC Vendors",
                     "Qualys SSL Labs", "Ookla Speedtest"]
    sources = {source for service in workmode.SERVICES for source in service.sources}
    assert sources == BLOCKED_SOURCES
    for service in workmode.SERVICES:
        assert service.link.startswith("https://"), service
        assert service.terms and not service.terms.endswith("."), service
        assert service.stops, service
    # Stay on: their terms allow work use.
    for source in ("greynoise", "feodo", "sslbl", "rdap", "crtsh", "nvd", "kev",
                   "epss", "doh", "iplogs", "endoflife"):
        assert workmode.service_for(source) is None, source


def test_every_source_it_lists_is_one_netzilla_asks():
    """A renamed source key would slip past work mode; this catches it."""
    code = "\n".join(path.read_text(encoding="utf-8") for path in SRC.rglob("*.py"))
    used = set(re.findall(r'source="([a-z0-9-]+)"', code))
    used |= set(re.findall(r'work_mode_block\("([a-z0-9-]+)"\)', code))
    assert BLOCKED_SOURCES <= used, BLOCKED_SOURCES - used
    # ...and everything else netzilla asks stays reachable in work mode.
    assert {"greynoise", "feodo", "sslbl"} <= used - BLOCKED_SOURCES


def test_config_keeps_work_mode(tmp_path):
    from netzilla.config import Config

    path = tmp_path / "config.toml"
    config = Config.load(path)
    assert config.work_mode is False
    config.work_mode = True
    config.save()
    assert re.search(r"\[general\][^\[]*\nwork_mode = true\n", path.read_text(encoding="utf-8"))
    assert Config.load(path).work_mode is True

    for written, expected in (('"yes"', True), ('"on"', True), ("1", True),
                              ('"off"', False), ("false", False), ('"maybe"', False)):
        path.write_text(f"[general]\nwork_mode = {written}\n", encoding="utf-8")
        assert Config.load(path).work_mode is expected, written


def test_work_mode_comes_from_config_or_the_flag(tmp_path):
    from netzilla.config import Config
    from netzilla.services import Services

    config = Config.load(tmp_path / "config.toml")
    assert Services(config).work_mode is False
    assert Services(config, work_mode=True).work_mode is True
    config.work_mode = True
    assert Services(config).work_mode is True


# --------------------------------------------------------- the refusal
def test_fetch_refuses_before_the_cache(tmp_path, asked):
    services = _services(tmp_path, work_mode=True)

    async def go():
        results = {}
        for source in sorted(BLOCKED_SOURCES):
            services.store.set(f"t:{source}", {"answer": "from before"}, 3600)
            results[source] = await services.fetch(
                source=source, url="https://example.invalid/", cache_key=f"t:{source}",
                ttl=3600)
        services.work_mode = False
        again = await services.fetch(source="ip-api", url="https://example.invalid/",
                                     cache_key="t:ip-api", ttl=3600)
        await services.aclose()
        return results, again

    results, again = asyncio.run(go())
    for source, result in results.items():
        service = workmode.service_for(source)
        assert not result.ok and not result.cached, source
        assert result.meta["work_mode"] == service.name
        assert result.error.startswith(workmode.PREFIX)
        assert service.link in result.error and workmode.HINT in result.error
        assert workmode.is_block(result)
    assert again.ok and again.cached        # switched off: the cache answers again
    assert asked == []


def test_clients_refuse_before_their_key_check(tmp_path, asked, no_env_keys):
    from netzilla.clients import (
        abusech, abuseipdb, ip_api, macvendors, ripestat, shodan, ssllabs, urlhaus,
        virustotal,
    )

    services = _services(tmp_path, work_mode=True)
    sha256 = "a" * 64

    async def go():
        results = [
            await ip_api.lookup(services, "8.8.8.8"),
            await ip_api.lookup(services, ""),
            await abuseipdb.check(services, "8.8.8.8"),
            await abuseipdb.check_block(services, "8.8.8.0/24"),
            await virustotal.check_ip(services, "8.8.8.8"),
            await virustotal.check_domain(services, "example.com"),
            await virustotal.check_url(services, "https://example.com/"),
            await virustotal.check_file(services, sha256),
            await virustotal.submit_url(services, "https://example.com/"),
            await abusech.threatfox(services, "example.com"),
            await abusech.malwarebazaar(services, sha256),
            await urlhaus.check_host(services, "example.com"),
            await urlhaus.check_url(services, "https://example.com/x"),
            await shodan.internetdb(services, "1.1.1.1"),
            await ripestat.network_info(services, "1.1.1.1"),
            await ripestat.as_overview(services, 13335),
            await macvendors.lookup(services, "00:11:22:33:44:55"),
            await ssllabs.info(services),
            await ssllabs.analyze(services, "example.com"),
        ]
        await services.aclose()
        return results

    for result in asyncio.run(go()):
        assert workmode.is_block(result), (result.source, result.error)
        assert "needs a key" not in result.error
    assert workmode.is_block(virustotal.submit_blocker(services))
    assert asked == []


def test_urlhaus_snapshot_is_left_alone_in_work_mode(tmp_path, monkeypatch, asked):
    from netzilla.clients import urlhaus
    from netzilla.local import urlhaus_offline

    path = _own_snapshot_path(tmp_path, monkeypatch)
    urlhaus_offline.write_snapshot(urlhaus_offline.parse_dump(CSV_EXPORT.encode()), path)

    async def go(work_mode):
        services = _services(tmp_path, offline=True, work_mode=work_mode)
        result = await urlhaus.check_url(services, "https://bad.example/x.exe")
        await services.aclose()
        return result

    assert asyncio.run(go(False)).ok                   # the snapshot answers...
    assert workmode.is_block(asyncio.run(go(True)))    # ...but not in work mode
    assert asked == []


def test_ssl_labs_stored_assessments_stay_unused(tmp_path):
    from netzilla.clients import ssllabs

    services = _services(tmp_path)
    services.store.set("ssllabs:example.com", {"status": "READY", "endpoints": []}, 3600)
    assert ssllabs.cached(services, "example.com") is not None
    services.work_mode = True
    assert ssllabs.cached(services, "example.com") is None
    result = asyncio.run(ssllabs.analyze(services, "example.com"))
    assert workmode.is_block(result) and not result.cached
    asyncio.run(services.aclose())


def test_messages_titles_and_lists():
    assert workmode.panel_title("AbuseIPDB unavailable") == "AbuseIPDB — off in work mode"
    assert workmode.panel_title("IP-API — unavailable") == "IP-API — off in work mode"
    assert workmode.panel_title("RIPEstat unavailable — using fallback") == \
        "RIPEstat — off in work mode"
    assert workmode.panel_title("") == "Service — off in work mode"
    assert not workmode.is_block(None)
    assert not workmode.is_block("Offline mode is on — network lookups are disabled.")
    message = workmode.message(workmode.service_for("ripestat"))
    assert workmode.is_block(message)
    assert message.splitlines() == [
        "Off in work mode: RIPEstat's commercial use needs the RIPE NCC's written "
        "permission.", "Terms: https://stat.ripe.net", workmode.HINT]
    assert workmode.and_list(["A"]) == "A"
    assert workmode.and_list(["A", "B", "C"]) == "A, B and C"
    assert workmode.short_names().endswith("SSL Labs and Ookla")
    assert len(workmode.summary_lines()) == len(workmode.SERVICES)


# ------------------------------------------------------- the app shows it
def test_header_palette_and_start_up_note(tmp_path, asked):
    async def script(app, pilot):
        titles = [c.title for c in app.get_system_commands(app.screen)]
        notes = [n.message for n in app._notifications]
        return app.sub_title, titles, notes

    sub, titles, notes = _run(_app(tmp_path, offline=False, work_mode=True), script)
    assert sub == f"v{__version__} · WORK MODE"
    assert "Work mode: switch off" in titles
    assert any("Work mode" in note for note in notes)
    sub, titles, _ = _run(_app(tmp_path), script)
    assert sub == f"v{__version__}" and "Work mode: switch on" in titles
    assert asked == []


def test_settings_switch_applies_and_saves_at_once(tmp_path):
    from textual.widgets import Static, Switch

    from netzilla.config import Config

    async def script(app, pilot):
        await app.action_show_tab("settings")
        await pilot.pause(0.3)
        pane = app._active_pane()
        switch = pane.query_one("#sw-work", Switch)
        before = switch.value
        switch.value = True
        await pilot.pause(0.2)
        on = (app.services.work_mode, Config.load(tmp_path / "config.toml").work_mode,
              app.sub_title, str(pane.query_one("#settings-feedback", Static).content))
        app.action_toggle_work_mode()                  # Ctrl+P "Work mode: switch off"
        await pilot.pause(0.2)
        off = (switch.value, app.services.work_mode,
               Config.load(tmp_path / "config.toml").work_mode, app.sub_title)
        return before, on, off

    before, on, off = _run(_app(tmp_path), script)
    assert before is False
    assert on[0] is True and on[1] is True and on[2].endswith("WORK MODE")
    assert on[3].startswith("✔ Work mode on and saved: IP-API, VirusTotal")
    assert len(on[3]) <= 156                           # one line at 160 columns
    assert off == (False, False, False, f"v{__version__}")


def test_settings_still_fits_160_by_50(tmp_path, monkeypatch, no_env_keys):
    from textual.widgets import Static

    monkeypatch.setenv("HOME", str(tmp_path))

    async def script(app, pilot):
        await pilot.press("f2")
        await pilot.pause(0.3)
        pane = app._active_pane()
        right = pane.query_one("#settings-right")
        line = str(pane.query_one("#settings-feedback", Static).content)
        return (pane.query_one("#settings-status").region.bottom,
                pane.query_one("#sw-work").region.height, right.max_scroll_y, line)

    bottom, switch_height, scroll, line = _run(_app(tmp_path, work_mode=True), script)
    assert bottom <= 49 and switch_height == 1 and scroll == 0
    # Keys for services that work mode turns off aren't "still needed".
    assert line == ("0/5 credentials set. Still needed: GreyNoise Community API Key"
                    " · off in work mode: AbuseIPDB, VirusTotal and abuse.ch")


def test_test_keys_leaves_work_mode_keys_untested(tmp_path, monkeypatch, asked):
    from textual.containers import VerticalScroll

    from netzilla.clients import greynoise, nvd
    from netzilla.services import ApiResult

    for name in KEY_ENV:
        monkeypatch.setenv(name, FAKE_KEY)

    async def answered(*_args, **_kwargs):
        return ApiResult.success("x", {})

    monkeypatch.setattr(greynoise, "check", answered)
    monkeypatch.setattr(nvd, "get_cve", answered)

    async def script(app, pilot):
        await app.action_show_tab("settings")
        await pilot.pause(0.3)
        pane = app._active_pane()
        await pilot.click("#act-test")
        await _settle(app, pilot, pane)
        results = pane.query_one("#settings-results", VerticalScroll)
        return "\n".join(_render(child.content) for child in results.children)

    text = _run(_app(tmp_path, work_mode=True), script)
    rows = {line.split()[1]: line for line in text.splitlines()
            if line.startswith("│ ") and len(line.split()) > 2}
    for service in ("AbuseIPDB", "VirusTotal", "URLhaus"):
        assert "not tested: off in work mode" in rows[service], text
    assert "WORKING" in rows["GreyNoise"] and "WORKING" in rows["NVD"]
    assert asked == []


def test_dash_says_what_work_mode_turned_off(tmp_path, asked):
    from textual.widgets import Static

    from netzilla.screens.dashboard import DashboardPane

    async def script(app, pilot):
        pane = app._active_pane()
        await _until(pilot, lambda: bool(pane._facts))
        await pilot.pause(0.2)
        work = _flat(clipboard.pane_text(pane))
        line = pane.query_one(".pane-desc", Static)
        work_line = str(line.content)
        app.set_work_mode(False, persist=False)
        await pilot.pause(0.2)
        return work, _flat(clipboard.pane_text(pane)), work_line, str(line.content)

    work, normal, work_line, normal_line = _run(_app(tmp_path, work_mode=True), script)
    # The line above REFRESH promises no ip-api.com call in work mode.
    assert work_line == DashboardPane.WORK_MODE_DESCRIPTION
    assert "ip-api.com" not in work_line and "off in work mode" in work_line
    assert normal_line == DashboardPane.DESCRIPTION and "ip-api.com" in normal_line
    assert "PUBLIC IP off in work mode (IP-API)" in work
    assert "local · work mode" in work
    assert "Ookla CLI work mode" in work
    assert work.count("off · work mode") == 3          # AbuseIPDB, VirusTotal, URLhaus keys
    assert "URLHAUS SNAPSHOT not used in work mode" in work
    assert f"WORK MODE on · {len(workmode.SERVICES)} services off · offline" in work
    assert "PUBLIC IP press REFRESH" in normal and "WORK MODE off · offline" in normal
    assert "off · work mode" not in normal
    assert asked == []


def test_dash_refresh_leaves_ip_api_alone(tmp_path, asked, monkeypatch):
    from netzilla.clients import ip_api

    called = []

    async def lookup(services, ip=""):
        called.append(ip)
        raise AssertionError("IP-API asked in work mode")

    monkeypatch.setattr(ip_api, "lookup", lookup)

    async def script(app, pilot):
        pane = app._active_pane()
        await _until(pilot, lambda: bool(pane._facts))
        pane.dispatch("refresh")
        await _settle(app, pilot, pane)
        return _flat(clipboard.pane_text(pane))

    text = _run(_app(tmp_path, work_mode=True), script)
    assert called == [] and "PUBLIC IP off in work mode (IP-API)" in text


# ------------------------------------------------------------- the tabs
def test_ip_lookup_in_work_mode(tmp_path, asked):
    async def script(app, pilot):
        full = await _press(app, pilot, "ip", "full", ip="8.8.8.8")
        empty = await _press(app, pilot, "ip", "full", ip="")
        return _flat(full).upper(), _flat(empty)

    full, empty = _run(_app(tmp_path, work_mode=True), script)
    for name in ("IP-API", "ABUSEIPDB", "VIRUSTOTAL"):
        assert f"{name} — OFF IN WORK MODE" in full, name
        assert f"{name} UNAVAILABLE" not in full and f"{name} — UNAVAILABLE" not in full
    assert "TYPE AN ADDRESS" in empty.upper()
    assert "work mode turns IP-API off" in empty
    assert asked == []


def test_bgp_lookup_answers_from_team_cymru(tmp_path, monkeypatch, asked):
    _fake_cymru(monkeypatch)

    async def script(app, pilot):
        return _flat(await _press(app, pilot, "bgp", "auto", resource="1.1.1.1"))

    text = _run(_app(tmp_path, work_mode=True), script)
    assert "RIPESTAT — OFF IN WORK MODE" in text.upper()
    assert "1.1.1.0/24" in text and "AS13335" in text and "CLOUDFLARENET" in text
    assert text.count("Team Cymru via DNS (RIPEstat off in work mode)") == 2
    assert "RPKI CHECK — OFF IN WORK MODE" in text.upper()
    assert "unavailable" not in text
    assert asked == []


def test_discovery_profile_takes_the_as_from_team_cymru(tmp_path, monkeypatch, asked):
    calls = []
    _fake_cymru(monkeypatch, calls)

    async def script(app, pilot):
        return _flat(await _press(app, pilot, "discovery", "profile", ip="1.1.1.1"))

    text = _run(_app(tmp_path, work_mode=True), script)
    assert calls == [("ip", "1.1.1.1"), ("asn", 13335)]
    assert "AS13335 — CLOUDFLARENET, US" in text and "1.1.1.0/24" in text
    assert "Team Cymru — all keyless" in text
    assert ("InternetDB, IP-API and RIPEstat are off in work mode" in text
            and "The AS and prefix come from Team Cymru over DNS." in text)
    partly = _section(text.upper(), "PARTLY ANSWERED", "SOURCES THAT DID RESPOND")
    assert "RDAP" in partly and "RIPESTAT" not in partly and "IP-API" not in partly
    assert asked == []


def test_discovery_profile_falls_back_without_work_mode_too(tmp_path, monkeypatch, asked):
    _fake_cymru(monkeypatch)

    async def script(app, pilot):
        return _flat(await _press(app, pilot, "discovery", "profile", ip="1.1.1.1"))

    text = _run(_app(tmp_path), script)       # offline: RIPEstat can't answer
    assert "AS13335 — CLOUDFLARENET, US" in text
    assert "off in work mode" not in text.lower()
    partly = _section(text.upper(), "PARTLY ANSWERED", "SOURCES THAT DID RESPOND")
    assert "RDAP" in partly and "RIPESTAT" not in partly


def test_flow_talkers_use_team_cymru_in_work_mode(tmp_path, monkeypatch):
    from netzilla.screens.flows import FlowPane

    _fake_cymru(monkeypatch)
    fake = SimpleNamespace(services=_services(tmp_path, work_mode=True))
    fake._cymru_geo = lambda ip: FlowPane._cymru_geo(fake, ip)
    fake._ip_api_off = lambda: FlowPane._ip_api_off(fake)
    assert asyncio.run(FlowPane._geo(fake, "1.1.1.1")) == ("AS13335", "CLOUDFLARENET, US", "AU")
    assert "Team Cymru" in FlowPane._geo_source(fake)
    asyncio.run(fake.services.aclose())


def test_mac_stays_local_in_work_mode(tmp_path, monkeypatch, asked):
    from netzilla import cli
    from netzilla.local import oui

    monkeypatch.setattr(oui, "match", lambda mac: (None, ""))
    monkeypatch.setattr(oui, "lookup_mac", lambda mac: None)
    monkeypatch.setattr(oui, "lookup", lambda prefix: None)

    async def one_shot():
        services = _services(tmp_path, work_mode=True)
        payload = await cli._dispatch(services, "mac", "00:11:22:33:44:55")
        await services.aclose()
        return payload

    payload = asyncio.run(one_shot())
    assert payload["vendor"] is None
    assert payload["source"] == "local only: macvendors.com is off in work mode"

    async def script(app, pilot):
        return _flat(await _press(app, pilot, "mac", "lookup", mac="00:11:22:33:44:55"))

    text = _run(_app(tmp_path, work_mode=True), script)
    assert "local table only — macvendors.com is off in work mode" in text
    assert asked == []


def test_ssl_labs_and_ookla_buttons_in_work_mode(tmp_path, asked):
    async def script(app, pilot):
        labs = await _press(app, pilot, "tls", "labs", host="example.com")
        ookla = await _press(app, pilot, "speed", "ookla")
        return _flat(labs), _flat(ookla)

    labs, ookla = _run(_app(tmp_path, work_mode=True), script)
    assert "SSL LABS — OFF IN WORK MODE" in labs.upper()
    assert "Qualys SSL Labs is for non-commercial use only" in labs
    assert "OOKLA TEST — OFF IN WORK MODE" in ookla.upper()
    assert "RUN SPEED TEST (Cloudflare's, built in) still works in work mode." in ookla
    assert asked == []


def test_threat_in_work_mode(tmp_path, monkeypatch, asked):
    from netzilla.clients import crtsh, rdap
    from netzilla.local import urlhaus_offline
    from netzilla.services import ApiResult

    path = _own_snapshot_path(tmp_path, monkeypatch)
    urlhaus_offline.write_snapshot(urlhaus_offline.parse_dump(CSV_EXPORT.encode()), path)

    async def registered(services, domain):
        return ApiResult.success("rdap", {"events": []})

    async def certificates(services, domain):
        return ApiResult.success("crtsh", [])

    monkeypatch.setattr(rdap, "domain", registered)
    monkeypatch.setattr(rdap, "registration_date", lambda data: "2020-01-02T00:00:00Z")
    monkeypatch.setattr(crtsh, "search", certificates)
    monkeypatch.setattr(crtsh, "earliest_date", lambda data: "2020-02-03")

    async def script(app, pilot):
        snapshot = await _press(app, pilot, "threat", "snapshot")
        check = await _press(app, pilot, "threat", "urlhaus", query="https://bad.example/x.exe")
        timeline = await _press(app, pilot, "threat", "timeline", query="example.com")
        return _flat(snapshot), _flat(check), _flat(timeline)

    snapshot, check, timeline = _run(_app(tmp_path, work_mode=True), script)
    assert "URLHAUS SNAPSHOT — OFF IN WORK MODE" in snapshot.upper()
    assert "URLS RECORDED" not in snapshot.upper()     # the snapshot wasn't read
    assert "OFF IN WORK MODE" in check.upper()
    assert "3919052" not in check and "malware_download" not in check
    assert "URLhaus and ThreatFox are off in work mode" in timeline
    assert "RDAP · crt.sh" in timeline and "RDAP · crt.sh · URLhaus" not in timeline
    assert asked == []


# --------------------------------------------- SUBMIT URL TO VT asks first
def _vt_ready(monkeypatch):
    """A key that VirusTotal would take, and a submit_url that records."""
    from netzilla.clients import virustotal
    from netzilla.services import ApiResult

    sent = []

    async def submit_url(services, url, **kwargs):
        sent.append(url)
        return ApiResult.failure("virustotal", "Not really sent: a test.")

    monkeypatch.setattr(virustotal, "_headers", lambda services: {"x-apikey": FAKE_KEY})
    monkeypatch.setattr(virustotal, "submit_url", submit_url)
    return sent


async def _ask(app, pilot, url):
    from netzilla.screens.confirm import ConfirmPrompt

    await app.action_show_tab("threat")
    await pilot.pause()
    pane = app._active_pane()
    pane.set_field("query", url)
    pane.dispatch("vtsubmit")
    assert await _until(pilot, lambda: isinstance(app.screen, ConfirmPrompt))
    await pilot.pause(0.1)
    return pane, app.screen


def test_vt_submit_asks_first_and_cancel_sends_nothing(tmp_path, monkeypatch, asked):
    sent = _vt_ready(monkeypatch)
    url = "https://bad.example/x"

    async def script(app, pilot):
        from netzilla.clients import virustotal

        pane, prompt = await _ask(app, pilot, url)
        asked_about = (prompt.prompt_title, prompt.note, prompt.confirm,
                       app.focused.id if app.focused else None)
        await pilot.press("enter")                       # CANCEL has the focus
        await _settle(app, pilot, pane)
        after_enter = _flat(clipboard.pane_text(pane))
        pane, prompt = await _ask(app, pilot, url)
        await pilot.press("escape")
        await _settle(app, pilot, pane)
        return asked_about, after_enter, list(sent), virustotal.SUBMIT_WARNING

    (title, note, confirm, focused), after, sent_then, warning = _run(_app(tmp_path), script)
    assert title == "SUBMIT TO VIRUSTOTAL?" and confirm == "SUBMIT"
    assert note.startswith(url + "\n\n") and warning in note
    assert focused == "confirm-cancel"
    assert "Nothing was sent to VirusTotal." in after
    assert sent_then == [] and sent == []
    assert asked == []


def test_vt_submit_sends_only_after_submit(tmp_path, monkeypatch, asked):
    sent = _vt_ready(monkeypatch)

    async def script(app, pilot):
        pane, prompt = await _ask(app, pilot, "https://bad.example/y")
        assert sent == []                                # not while it asks
        await pilot.click("#confirm-ok")
        await _settle(app, pilot, pane)
        return _flat(clipboard.pane_text(pane))

    text = _run(_app(tmp_path), script)
    assert sent == ["https://bad.example/y"]
    assert "Not really sent: a test." in text and "Nothing was sent" not in text
    assert asked == []


def test_vt_submit_never_asks_when_it_cannot_send(tmp_path, monkeypatch, asked):
    from netzilla.clients import virustotal
    from netzilla.screens.confirm import ConfirmPrompt
    from netzilla.services import MissingCredential

    sent = _vt_ready(monkeypatch)

    async def script(app, pilot):
        seen = []
        text = await _press(app, pilot, "threat", "vtsubmit", query="https://bad.example/z")
        seen.append(isinstance(app.screen, ConfirmPrompt))
        return _flat(text), seen

    text, seen = _run(_app(tmp_path, work_mode=True), script)
    assert seen == [False] and sent == []
    assert "VIRUSTOTAL SUBMISSION — OFF IN WORK MODE" in text.upper()

    def no_key(services):
        raise MissingCredential("VirusTotal", "VirusTotal API Key")

    monkeypatch.setattr(virustotal, "_headers", no_key)
    text, seen = _run(_app(tmp_path), script)
    assert seen == [False] and sent == []
    assert "VirusTotal needs a key" in text
    assert asked == []


def test_the_warning_is_on_the_card_and_in_the_question():
    from netzilla.clients.virustotal import SUBMIT_WARNING
    from netzilla.help import get_help

    assert SUBMIT_WARNING == ("The URL becomes visible to VirusTotal's community. Never "
                              "submit internal URLs or links with tokens in them.")
    card = get_help("ThreatIntelPane", "vtsubmit", "linux")
    assert card.note.startswith(SUBMIT_WARNING) and "asks before it sends" in card.note
    source = (SRC / "screens" / "threat_intel.py").read_text(encoding="utf-8")
    assert "virustotal.SUBMIT_WARNING" in source


# ------------------------------------------------------ adding URLhaus
def test_snapshot_button_shows_how_to_add_urlhaus(tmp_path):
    from netzilla.local import urlhaus_offline

    steps = urlhaus_offline.SETUP_STEPS
    assert [line[:3] for line in steps.splitlines() if line[:1].isdigit()] == \
        ["1. ", "2. ", "3. ", "4. ", "5. "]
    for needed in ("https://auth.abuse.ch/", "SETTINGS (F2)", "TEST KEYS",
                   "netzilla --update-urlhaus", "https://urlhaus.abuse.ch/api/",
                   "netzilla --import-urlhaus FILE"):
        assert needed in steps, needed
    assert max(len(line) for line in steps.splitlines()) <= 76

    async def script(app, pilot):
        return _flat(await _press(app, pilot, "threat", "snapshot"))

    text = _run(_app(tmp_path), script)
    assert "HOW TO ADD URLHAUS" in text.upper()
    assert _flat(steps) in text


def test_readmes_explain_urlhaus_and_work_mode():
    from netzilla.local import urlhaus_offline

    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    section = _section(readme_txt, " Adding URLhaus to netzilla\n", " Optional key")
    for needed in ("https://auth.abuse.ch/", "netzilla --update-urlhaus",
                   "netzilla --import-urlhaus", "https://urlhaus.abuse.ch/api/",
                   "https://abuse.ch/terms-of-use/", "Work mode"):
        assert needed in section, needed
    assert urlhaus_offline.GET_A_KEY in section
    six = _flat(_section(readme_txt, "\n 6. DATA SOURCES", "\n 7. PROJECT LAYOUT"))
    assert "Work mode turns those off together" in six
    assert "Feodo Tracker and SSLBL stay on" in six
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "### Work mode" in readme_md and "### Adding URLhaus to netzilla" in readme_md
    md = _flat(_section(readme_md, "### Adding URLhaus to netzilla", "\n## "))
    assert "netzilla --update-urlhaus" in md and "https://auth.abuse.ch/" in md


# -------------------------------------------------- command line, window
def test_cli_one_shots_follow_work_mode(tmp_path, capsys, asked):
    from netzilla import cli

    config = str(tmp_path / "config.toml")
    assert cli.build_parser().parse_args(["--work-mode", "ip", "8.8.8.8"]).work_mode
    assert "--work-mode" in cli.build_parser().format_help()
    assert cli._main(["--config", config, "--work-mode", "ip", "8.8.8.8"]) == 1
    err = capsys.readouterr().err
    assert "Off in work mode: IP-API's free service is for non-commercial use only." in err
    assert asked == []


def test_cli_refuses_urlhaus_downloads_in_work_mode(tmp_path, monkeypatch, capsys):
    from netzilla import cli
    from netzilla.config import Config

    def no_download(**_kwargs):
        raise AssertionError("downloaded in work mode")

    monkeypatch.setattr(httpx, "Client", no_download)
    dump = tmp_path / "dump.csv"
    dump.write_text(CSV_EXPORT, encoding="utf-8")
    config = tmp_path / "config.toml"

    assert cli._main(["--config", str(config), "--work-mode", "--update-urlhaus"]) == 1
    assert "Off in work mode: abuse.ch gives URLhaus" in capsys.readouterr().err

    saved = Config.load(config)
    saved.work_mode = True
    saved.save()
    assert cli._main(["--config", str(config), "--import-urlhaus", str(dump)]) == 1
    assert "https://abuse.ch/terms-of-use/" in capsys.readouterr().err


def test_window_takes_work_mode():
    from netzilla.window import build_parser
    from netzilla.window.tkwindow import Options

    assert build_parser().parse_args(["--work-mode"]).work_mode is True
    assert build_parser().parse_args([]).work_mode is False
    assert Options().work_mode is False


# ------------------------------------------------------------ the skyline
def _png_chunks(path: pathlib.Path) -> list[str]:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    chunks, at = [], 8
    while at < len(data):
        length, kind = struct.unpack(">I4s", data[at:at + 8])
        chunks.append(kind.decode("ascii"))
        at += 12 + length
    return chunks


def test_dash_skyline_is_the_new_picture():
    from PIL import Image

    from netzilla.graphics import banner

    assert banner.PICTURES["city"].file == "skyline.png"
    skyline = DATA / "skyline.png"
    with Image.open(skyline) as picture:
        assert picture.mode == "L" and picture.size == (821, 291)
        assert not picture.info.get("exif")
    assert set(_png_chunks(skyline)) == {"IHDR", "IDAT", "IEND"}   # no metadata
    assert not (DATA / "tokyo.png").exists()
    notices = (DATA / "THIRD-PARTY-NOTICES.txt").read_text(encoding="utf-8")
    assert "data/skyline.png" in notices and "tokyo.png" not in notices


def test_team_cymru_credit_names_its_new_uses():
    from netzilla import credits

    cymru = next(c for c in credits.all_credits() if c.name == "Team Cymru")
    assert "DISCOVERY when RIPEstat can't answer" in cymru.used_for
    assert "FLOW in work mode" in cymru.used_for
