"""Tests for netzilla 4.9.4: within the licences and terms of what it uses.

  * no URLhaus data ships with netzilla (abuse.ch's terms): --update-urlhaus
    downloads the user's own through abuse.ch's keyed export, the key never
    shows up in a message or a log, --import-urlhaus reads the CSV export,
    and without a snapshot THREAT, DASH and the fallback say how to get one
  * SSL LABS GRADE says the hostname goes to Qualys and shows SSL Labs' /info
    messages before any assessment is requested, and requests none when
    those messages can't be fetched; its card suggests the user's own site
  * OOKLA TEST never accepts Ookla's licence for the user, gives the CLI no
    input, and says how to accept it when it hasn't been
  * the NVD notice, the Have I Been Pwned link and the EOSL.ai credit
  * data/THIRD-PARTY-NOTICES.txt, `netzilla --licenses`, and the notices
    packaging/build_exe.py writes for netzilla.exe (and the workflow ships)

Nothing here touches the network: HTTP is answered by mock transports, and
the speed-test "CLIs" are small scripts. No real key is used or printed.
"""

from __future__ import annotations

import asyncio
import gzip
import importlib.util
import io
import logging
import os
import pathlib
import subprocess
import sys
import time
from types import SimpleNamespace

import httpx
import pytest
from rich.console import Console

from netzilla import __version__, clipboard

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "src" / "netzilla" / "data"

# A made-up key with characters that change when they go into a URL path.
FAKE_KEY = "fake-key/for+tests=only"
QUOTED_KEY = "fake-key%2Ffor%2Btests%3Donly"

NVD_NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."

CSV_EXPORT = """\
################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
# Last updated: 2026-12-06 03:55:02 (UTC)                      #
#                                                              #
# Terms Of Use: https://urlhaus.abuse.ch/api/                  #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3919053","2026-12-06 03:50:07","http://119.185.241.38:33473/i","online","2026-12-06 03:50:07","malware_download","32-bit,elf,mips,Mozi","https://urlhaus.abuse.ch/url/3919053/","geenensp"
"3919052","2026-12-05 21:14:40","https://bad.example/x.exe","offline","None","malware_download","None","https://urlhaus.abuse.ch/url/3919052/","anonymous"
"""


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


def _mock_http(monkeypatch, handler):
    """Every Services instance talks to `handler` instead of the network."""
    from netzilla import services as services_mod

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def fake_client(self):
        return client

    monkeypatch.setattr(services_mod.Services, "client", fake_client)


def _mock_download(monkeypatch, handler):
    """--update-urlhaus's own (synchronous) client talks to `handler`."""
    real = httpx.Client

    def client(**kwargs):
        return real(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "Client", client)


def _own_snapshot_path(tmp_path, monkeypatch):
    from netzilla.local import urlhaus_offline

    path = tmp_path / "own" / "urlhaus.csv.gz"
    monkeypatch.setattr(urlhaus_offline, "user_snapshot_path", lambda: path)
    urlhaus_offline.reload()
    return path


def _flat(text: str) -> str:
    """The words on screen, with panel side borders taken out, so a phrase
    that wraps inside a panel still reads as one."""
    return " ".join(text.replace("│", " ").split())


def _build_module():
    spec = importlib.util.spec_from_file_location("build_exe",
                                                  ROOT / "packaging" / "build_exe.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    return build


# ----------------------------------------------------------- version
def test_version_is_494():
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    assert __version__ == "4.9.4"
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == __version__


def test_docs_name_494():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    assert " netzilla 4.9.4\n" in readme_txt
    assert " 4.9.4 — within the licences and terms of everything it uses." in readme_txt
    assert "netzilla-4.9.4.tar.gz" in readme_txt
    assert "netzilla-4.9.3.tar.gz" not in readme_txt
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Version 4.9.4." in readme_md and "**4.9.4**" in readme_md
    friend = (ROOT / "INSTALL-FOR-FRIEND.txt").read_text(encoding="utf-8")
    assert "Installing netzilla 4.9.4" in friend
    assert "netzilla-4.9.4-friend.tar.gz" in friend
    assert "4.9.3" not in friend


def test_docs_no_longer_promise_a_bundled_snapshot():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    assert 'should show "URLhaus snapshot 56,193 URLs"' not in readme_txt
    assert "urlhaus_snapshot.csv.gz" not in readme_txt
    assert "none (dated 2026-09-19)" not in readme_txt
    assert "unmetered, CC BY 4.0" not in readme_txt
    assert " 11. LICENCES AND CREDITS" in readme_txt
    assert NVD_NOTICE in readme_txt
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    assert NVD_NOTICE in readme_md
    assert "(https://haveibeenpwned.com)" in readme_md and "(https://eosl.ai)" in readme_md
    assert "THIRD-PARTY-NOTICES.txt" in readme_md


# ------------------------------------------------------------- URLhaus
def test_no_urlhaus_data_ships_with_netzilla():
    from netzilla.local import urlhaus_offline

    assert not (DATA / "urlhaus_snapshot.csv.gz").exists()
    assert sorted(p.name for p in DATA.glob("*.csv.gz")) == ["bt_numbers.csv.gz", "oui.csv.gz"]
    assert not hasattr(urlhaus_offline, "BUNDLED")
    assert "urlhaus" not in (ROOT / "pyproject.toml").read_text(encoding="utf-8").lower()


def test_without_a_snapshot_there_is_nothing_to_answer_from():
    from netzilla.local import urlhaus_offline

    assert urlhaus_offline.active_path() is None
    snap = urlhaus_offline.snapshot()
    assert not snap.available and snap.count == 0 and snap.path is None
    assert snap.lookup_host("bad.example") == []


def test_fallback_without_a_snapshot_says_how_to_get_one(tmp_path):
    from netzilla.clients import urlhaus
    from netzilla.config import Config
    from netzilla.services import Services

    def handler(request):
        raise httpx.ConnectError("unreachable")

    config = Config(path=tmp_path / "config.toml")
    config.credentials = {"abusech_auth_key": "test-abusech"}
    services = Services(config)
    services._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    result = asyncio.run(urlhaus.check_host(services, "bad.example"))
    assert not result.ok
    assert "Live API unavailable" in result.error
    assert "--update-urlhaus" in result.error and "abuse.ch's terms" in result.error

    offline = Services(config, offline=True)
    result = asyncio.run(urlhaus.check_url(offline, "http://bad.example/x"))
    assert not result.ok and "Offline mode." in result.error
    assert "doesn't ship one" in result.error


def test_update_needs_the_users_own_key_and_never_calls_without_it(monkeypatch):
    from netzilla.local import urlhaus_offline

    def handler(request):  # pragma: no cover
        raise AssertionError("downloaded without a key")

    _mock_download(monkeypatch, handler)
    with pytest.raises(urlhaus_offline.DownloadError) as info:
        urlhaus_offline.update_from_abusech("   ")
    assert "https://auth.abuse.ch/" in str(info.value)
    assert "SETTINGS" in str(info.value)


def test_update_downloads_the_keyed_export_into_the_users_snapshot(tmp_path, monkeypatch, caplog):
    from netzilla.local import urlhaus_offline

    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, text=CSV_EXPORT)

    path = _own_snapshot_path(tmp_path, monkeypatch)
    _mock_download(monkeypatch, handler)
    caplog.set_level(logging.DEBUG)
    assert urlhaus_offline.update_from_abusech(FAKE_KEY) == 2
    assert seen == [f"https://urlhaus-api.abuse.ch/v2/files/exports/{QUOTED_KEY}/recent.csv"]
    assert path.exists()
    for record in caplog.records:
        message = record.getMessage()
        assert FAKE_KEY not in message and QUOTED_KEY not in message
    snap = urlhaus_offline.snapshot()
    assert snap.available and snap.count == 2 and snap.path == path
    hit = snap.lookup_url("http://119.185.241.38:33473/i")[0]
    assert hit.tags == ("32-bit", "elf", "mips", "Mozi")
    assert hit.url_status == "online" and hit.reporter == "geenensp"
    assert hit.date_added == "2026-12-06 03:50:07"
    quiet = snap.lookup_url("https://bad.example/x.exe")[0]
    assert quiet.tags == () and quiet.last_online == ""
    assert snap.newest == "2026-12-06 03:50:07"


@pytest.mark.parametrize("status,body,words", [
    (401, "Unauthorized", "turned the Auth-Key down (HTTP 401)"),
    (403, "Forbidden", "turned the Auth-Key down (HTTP 403)"),
    (429, "Too many requests", "at most once every 5 minutes"),
    (500, f"error at /v2/files/exports/{QUOTED_KEY}/recent.csv", "HTTP 500"),
])
def test_update_errors_never_show_the_key(tmp_path, monkeypatch, status, body, words):
    from netzilla.local import urlhaus_offline

    _own_snapshot_path(tmp_path, monkeypatch)
    _mock_download(monkeypatch, lambda request: httpx.Response(status, text=body))
    with pytest.raises(urlhaus_offline.DownloadError) as info:
        urlhaus_offline.update_from_abusech(FAKE_KEY)
    message = str(info.value)
    assert words in message
    assert FAKE_KEY not in message and QUOTED_KEY not in message
    assert not urlhaus_offline.snapshot().available


def test_update_connection_errors_never_show_the_key(tmp_path, monkeypatch):
    from netzilla.local import urlhaus_offline

    def handler(request):
        raise httpx.ConnectError(f"could not reach {request.url}")

    _own_snapshot_path(tmp_path, monkeypatch)
    _mock_download(monkeypatch, handler)
    with pytest.raises(urlhaus_offline.DownloadError) as info:
        urlhaus_offline.update_from_abusech(FAKE_KEY)
    message = str(info.value)
    assert "ConnectError" in message and "<your Auth-Key>" in message
    assert FAKE_KEY not in message and QUOTED_KEY not in message


def test_csv_export_without_its_header_line_still_reads():
    from netzilla.local import urlhaus_offline

    body = "\n".join(line for line in CSV_EXPORT.splitlines() if not line.startswith("#"))
    entries = urlhaus_offline.parse_dump(body.encode())
    assert [e.id for e in entries] == ["3919053", "3919052"]
    assert entries[0].threat == "malware_download"
    # The plain URL list is still told apart from the CSV export.
    listed = urlhaus_offline.parse_dump(b"# urls\nhttp://bad.example/a\n")
    assert listed[0].url_status == "listed" and listed[0].id == ""


def test_cli_update_prints_no_key_and_reminds_of_the_terms(tmp_path, monkeypatch, capsys):
    from netzilla import cli

    def handler(request):
        return httpx.Response(200, text=CSV_EXPORT)

    path = _own_snapshot_path(tmp_path, monkeypatch)
    _mock_download(monkeypatch, handler)
    monkeypatch.setenv("NETZILLA_ABUSECH_AUTH_KEY", FAKE_KEY)
    assert cli.main(["--update-urlhaus", "--config", str(tmp_path / "config.toml")]) == 0
    out, err = capsys.readouterr()
    assert "<your Auth-Key>" in out and f"Wrote 2 URLhaus entries to {path}" in out
    assert "abuse.ch/terms-of-use" in out and "don't pass it on" in out
    assert FAKE_KEY not in out + err and QUOTED_KEY not in out + err


def test_cli_update_without_a_key_says_where_to_get_one(tmp_path, monkeypatch, capsys):
    from netzilla import cli
    from netzilla.config import CREDENTIAL_KEYS

    for key in CREDENTIAL_KEYS:
        monkeypatch.delenv(f"NETZILLA_{key.upper()}", raising=False)
    _mock_download(monkeypatch, lambda request: pytest.fail("downloaded without a key"))
    assert cli.main(["--update-urlhaus", "--config", str(tmp_path / "config.toml")]) == 1
    out, err = capsys.readouterr()
    assert "Downloading" not in out      # nothing to download without a key
    assert "https://auth.abuse.ch/" in err and "--import-urlhaus FILE" in err


def test_cli_imports_the_csv_export(tmp_path, monkeypatch, capsys):
    from netzilla import cli
    from netzilla.local import urlhaus_offline

    path = _own_snapshot_path(tmp_path, monkeypatch)
    source = tmp_path / "recent.csv"
    source.write_text(CSV_EXPORT, encoding="utf-8")
    assert cli.main(["--import-urlhaus", str(source)]) == 0
    assert "Wrote 2 URLhaus entries" in capsys.readouterr().out
    assert urlhaus_offline.snapshot().count == 2
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        assert "32-bit|elf|mips|Mozi" in handle.read()


def test_threat_snapshot_button_without_and_with_a_snapshot(tmp_path, monkeypatch):
    from netzilla.local import urlhaus_offline

    async def script(app, pilot):
        before = await _press(app, pilot, "threat", "snapshot")
        path = _own_snapshot_path(tmp_path, monkeypatch)
        urlhaus_offline.write_snapshot(urlhaus_offline.parse_dump(CSV_EXPORT.encode()), path)
        after = await _press(app, pilot, "threat", "snapshot")
        return before, after

    before, after = (_flat(t) for t in _run(_app(tmp_path), script))
    assert "NO OFFLINE URLHAUS SNAPSHOT YET" in before.upper()
    assert "netzilla --update-urlhaus" in before and "not pass it on" in before
    assert "yours, from abuse.ch" in after and "URLS RECORDED 2" in after.upper()


def test_dash_data_panel_says_how_to_get_a_snapshot(tmp_path):
    from netzilla.config import Config
    from netzilla.screens.dashboard import DashboardPane
    from netzilla.services import Services
    from netzilla.themes import get_palette

    config = Config(path=tmp_path / "config.toml")
    fake = SimpleNamespace(services=Services(config, offline=True),
                           palette=get_palette(config.theme),
                           _facts={"snapshot": (0, ""), "oui": 54061})
    console = Console(width=60, file=io.StringIO(), color_system=None, record=True)
    console.print(DashboardPane._data_panel(fake))
    text = console.export_text()
    assert "none yet · --update-urlhaus" in text
    assert "not installed" not in text


def test_urlhaus_cards_no_longer_mention_a_bundled_copy():
    from netzilla.help import get_help

    snapshot = get_help("ThreatIntelPane", "snapshot", "linux")
    assert "bundled" not in snapshot.usage and "abuse.ch" in snapshot.usage
    assert "--update-urlhaus" in get_help("ThreatIntelPane", "urlhaus", "linux").usage


# ------------------------------------------------------------ SSL Labs
INFO = {"engineVersion": "2.4.3", "criteriaVersion": "2009q", "maxAssessments": 7,
        "currentAssessments": 0, "newAssessmentCoolOff": 1000,
        "messages": ["This assessment service is provided free of charge by Qualys "
                     "SSL Labs, subject to our terms and conditions: "
                     "https://www.ssllabs.com/about/terms.html"]}
READY = {"host": "www.example.org", "status": "READY", "engineVersion": "2.4.3",
         "criteriaVersion": "2009q",
         "endpoints": [{"ipAddress": "192.0.2.10", "serverName": "www.example.org",
                        "grade": "A", "hasWarnings": False}]}


def test_ssllabs_messages_are_read_defensively():
    from netzilla.clients import ssllabs

    assert ssllabs.messages(INFO) == INFO["messages"]
    assert ssllabs.messages({"messages": "one line"}) == ["one line"]
    assert ssllabs.messages({"messages": ["", "  ", None, {"x": 1}, "kept"]}) == ["kept"]
    assert ssllabs.messages({"messages": 42}) == []
    assert ssllabs.messages(None) == [] and ssllabs.messages([]) == []
    assert "shared with Qualys" in ssllabs.NOTICE
    assert "permission" in ssllabs.NOTICE and ssllabs.TERMS_URL in ssllabs.NOTICE


def test_ssllabs_info_is_asked_once_an_hour(tmp_path):
    from netzilla.clients import ssllabs
    from netzilla.config import Config
    from netzilla.services import Services

    seen = []

    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(200, json=INFO)

    services = Services(Config(path=tmp_path / "config.toml"))
    services._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    first = asyncio.run(ssllabs.info(services))
    second = asyncio.run(ssllabs.info(services))
    assert first.ok and second.ok and second.cached
    assert seen == ["/api/v3/info"]


def test_labs_shows_the_notice_and_messages_before_the_assessment(tmp_path, monkeypatch):
    seen = []

    def handler(request):
        seen.append(request.url.path)
        if request.url.path.endswith("/info"):
            return httpx.Response(200, json=INFO)
        assert request.url.params["host"] == "www.example.org"
        return httpx.Response(200, json=READY)

    _mock_http(monkeypatch, handler)

    async def script(app, pilot):
        return await _press(app, pilot, "tls", "labs", host="www.example.org")

    text = _flat(_run(_app(tmp_path, offline=False), script))
    assert seen == ["/api/v3/info", "/api/v3/analyze"]
    assert "QUALYS SSL LABS" in text.upper() and "shared with Qualys" in text
    assert "MESSAGES FROM SSL LABS" in text.upper()
    assert "provided free of charge by Qualys SSL Labs" in text
    assert text.index("shared with Qualys") < text.index("provided free of charge")
    assert text.index("provided free of charge") < text.upper().index("GRADE A")


def test_labs_requests_no_assessment_without_the_messages(tmp_path, monkeypatch):
    seen = []

    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(503, text="maintenance")

    _mock_http(monkeypatch, handler)

    async def script(app, pilot):
        return await _press(app, pilot, "tls", "labs", host="www.example.org")

    text = _flat(_run(_app(tmp_path, offline=False), script))
    assert seen == ["/api/v3/info"]
    assert "no assessment was requested" in text


def test_labs_answers_from_this_machines_cache_without_asking(tmp_path):
    from netzilla.cache import Store

    store = Store(tmp_path / "cache.sqlite3")
    store.set("ssllabs:www.example.org", READY, 3600)
    store.close()

    async def script(app, pilot):
        return await _press(app, pilot, "tls", "labs", host="www.example.org")

    text = _flat(_run(_app(tmp_path), script))   # offline: no network at all
    assert "GRADE A" in text.upper() and "shared with Qualys" in text
    assert "no assessment was requested" not in text


def test_labs_card_and_tab_point_at_sites_you_may_test():
    from netzilla.help import get_help
    from netzilla.screens.ssl_tls import SSLTLSPane

    card = get_help("SSLTLSPane", "labs", "linux")
    joined = " ".join(card.targets)
    for other_peoples in ("github.com", "ssllabs.com", "badssl.com"):
        assert other_peoples not in joined
    assert "your own" in joined and "permission" in card.note
    assert "Qualys" in SSLTLSPane.DESCRIPTION and "permission" in SSLTLSPane.DESCRIPTION


# --------------------------------------------------------------- Ookla
def test_ookla_is_never_told_the_licence_is_accepted(monkeypatch):
    from netzilla.local import speed

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((list(cmd), kwargs))
        out = '{"ping": {"latency": 9.8}, "download": {"bandwidth": 1250000}}'
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(speed, "ookla_command", lambda: "/opt/ookla/speedtest")
    monkeypatch.setattr(speed.subprocess, "run", fake_run)
    result = speed._run_ookla(lambda message: None)
    assert round(result["download_mbps"]) == 10
    (cmd, kwargs), = calls
    assert cmd == ["/opt/ookla/speedtest", "--format=json"]
    assert not any("accept" in part for part in cmd)
    assert kwargs["stdin"] is subprocess.DEVNULL


@pytest.mark.skipif(sys.platform == "win32", reason="the fake CLI is a shell script")
def test_ookla_licence_prompt_becomes_a_hint_without_waiting(tmp_path, monkeypatch):
    from netzilla.local import speed

    script = tmp_path / "speedtest"
    script.write_text(
        "#!/bin/sh\n"
        "echo 'You may only use this Speedtest software and information generated'\n"
        "echo 'from it for personal, non-commercial use.'\n"
        "printf 'Do you accept the license? [type YES to accept]: '\n"
        "read answer || { echo 'License acceptance required.' >&2; exit 1; }\n"
        "echo '{}'\n")
    script.chmod(0o755)
    monkeypatch.setattr(speed, "ookla_command", lambda: str(script))
    started = time.monotonic()
    with pytest.raises(RuntimeError) as info:
        speed._run_ookla(lambda message: None)
    assert time.monotonic() - started < 20
    assert str(info.value) == speed.OOKLA_LICENCE


def test_speed_tab_shows_the_licence_hint(tmp_path, monkeypatch):
    from netzilla.local import speed

    async def refused(progress=None):
        raise RuntimeError(f"Ookla speedtest: RuntimeError: {speed.OOKLA_LICENCE}")

    monkeypatch.setattr(speed, "available", lambda: True)
    monkeypatch.setattr(speed, "run_test", refused)

    async def script(app, pilot):
        return await _press(app, pilot, "speed", "ookla")

    text = _flat(_run(_app(tmp_path), script))
    assert "OOKLA'S LICENCE FIRST" in text.upper()
    assert "doesn't accept it for you" in text
    assert "SPEED TEST FAILED" not in text.upper()


def test_ookla_card_says_the_licence_is_yours():
    from netzilla.help import get_help

    assert "licence" in get_help("SpeedTestPane", "ookla", "linux").note


# ------------------------------------------------------------- credits
def test_nvd_notice_on_the_tabs_that_use_it():
    from netzilla.clients import nvd
    from netzilla.screens.discovery import DiscoveryPane
    from netzilla.screens.threat_intel import ThreatIntelPane

    assert nvd.NOTICE == NVD_NOTICE
    assert NVD_NOTICE in ThreatIntelPane.DESCRIPTION
    assert NVD_NOTICE in DiscoveryPane.DESCRIPTION


def test_breach_search_links_to_haveibeenpwned(tmp_path, monkeypatch):
    from netzilla.screens.creds import CredsPane

    breaches = [{"Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com",
                 "BreachDate": "2013-10-04", "PwnCount": 152445165,
                 "DataClasses": ["Email addresses", "Passwords"]}]
    _mock_http(monkeypatch, lambda request: httpx.Response(200, json=breaches))

    async def script(app, pilot):
        return await _press(app, pilot, "creds", "breach", term="adobe")

    text = _flat(_run(_app(tmp_path, offline=False), script))
    assert "haveibeenpwned.com · CC BY 4.0" in text
    assert "haveibeenpwned.com" in CredsPane.DESCRIPTION
    assert "CC BY 4.0" in CredsPane.DESCRIPTION


def test_every_eosl_panel_credits_eosl(tmp_path, monkeypatch):
    from netzilla.clients import eosl
    from netzilla.screens import lifecycle

    _mock_http(monkeypatch, lambda request: httpx.Response(
        200, text="WS-C3850-24T-L: past end of service life (2025-10-31)"))

    async def script(app, pilot):
        return await _press(app, pilot, "lifecycle", "part", part="WS-C3850-24T-L")

    text = _flat(_run(_app(tmp_path, offline=False), script))
    assert "live · source: EOSL.ai (eosl.ai)" in text
    assert lifecycle._eosl_credit(True) == "cached · source: EOSL.ai (eosl.ai)"
    assert "eosl.ai" in lifecycle.LifecyclePane.DESCRIPTION
    assert "the data is CC BY 4.0" not in (eosl.__doc__ or "")


# ------------------------------------------------------------- notices
def test_notices_file_ships_and_carries_what_the_licences_ask():
    notices = (DATA / "THIRD-PARTY-NOTICES.txt").read_text(encoding="utf-8")
    assert '"data/*.txt"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    flat = _flat(notices)
    # bluetooth-numbers (MIT): the copyright line and the permission notice.
    assert "Copyright (c) 2022 Koen Vervloesem" in notices
    assert _flat("The above copyright notice and this permission notice shall be "
                 "included in all copies or substantial portions of the Software.") in flat
    # Nordic's Bluetooth Numbers Database (BSD-3-Clause): notice, all three
    # conditions and the disclaimer.
    assert "Copyright (c) 2019 - 2020, Nordic Semiconductor ASA" in notices
    for clause in ("1. Redistributions of source code must retain",
                   "2. Redistributions in binary form must reproduce",
                   "3. Neither the name of Nordic Semiconductor ASA",
                   "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS"):
        assert _flat(clause) in flat, clause
    for credit in (NVD_NOTICE, "https://haveibeenpwned.com",
                   "https://creativecommons.org/licenses/by/4.0/", "https://eosl.ai",
                   "https://standards-oui.ieee.org/", "data/fonts/OFL.txt",
                   "https://www.ssllabs.com/about/terms.html",
                   "https://abuse.ch/terms-of-use/", "https://www.speedtest.net/about/eula"):
        assert credit in notices, credit
    assert "netzilla ships no URLhaus data" in flat


def test_licenses_flag_prints_the_licence_and_the_notices(capsys):
    from netzilla import cli

    assert cli.main(["--licenses"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("netzilla's licence")
    assert "MIT License" in out and "Permission is hereby granted" in out
    assert "Nordic Semiconductor ASA" in out and NVD_NOTICE in out
    assert cli.main(["--licences"]) == 0


def test_a_frozen_build_prints_and_reports_its_own_notices(tmp_path, monkeypatch, capsys):
    from netzilla import cli, notices
    from netzilla.window import tkwindow

    assert notices.bundled() is None and tkwindow._bundled_notices() == 0
    (tmp_path / notices.FILENAME).write_text("everything inside the exe\n", encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert notices.bundled() == tmp_path / notices.FILENAME
    assert tkwindow._bundled_notices() == len("everything inside the exe\n")
    assert cli.main(["--licenses"]) == 0
    assert capsys.readouterr().out == "everything inside the exe\n"


def test_exe_build_puts_the_notices_inside_and_beside_it():
    build = _build_module()
    notices = pathlib.Path("work") / "THIRD-PARTY-NOTICES.txt"
    command = build.pyinstaller_command("4.9.4", None, False, True, notices)
    at = command.index("--add-data")
    assert command[at + 1] == f"{notices}{os.pathsep}."
    assert "--add-data" not in build.pyinstaller_command("4.9.4", None, False, True)
    assert command[-1].endswith("netzilla_exe.py")
    source = (ROOT / "packaging" / "build_exe.py").read_text(encoding="utf-8")
    assert "shutil.copyfile(notices, built.parent / NOTICES)" in source


def test_exe_notices_cover_python_and_every_runtime_library():
    build = _build_module()
    names = {d.metadata["Name"].lower() for d in build.runtime_distributions()}
    for needed in ("netzilla", "textual", "rich", "httpx", "httpcore", "h11", "idna",
                   "certifi", "anyio", "pillow", "bleak"):
        assert needed in names, needed
    for build_only in ("pytest", "pip", "pyflakes", "setuptools", "pluggy"):
        assert build_only not in names, build_only

    text = build.third_party_notices("4.9.4")
    assert text.startswith("netzilla 4.9.4: licences and notices")
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").strip() in text
    assert "Nordic Semiconductor ASA" in text and NVD_NOTICE in text
    assert "3. WHAT IS BUILT INTO NETZILLA.EXE" in text
    assert f"Python {sys.version.split()[0]}" in text
    for dist in build.runtime_distributions():
        if dist.metadata["Name"].lower() == "netzilla":
            continue
        assert f"{dist.metadata['Name']} {dist.version}" in text
    textual = next(d for d in build.runtime_distributions()
                   if d.metadata["Name"].lower() == "textual")
    assert any("Permission is hereby granted" in body
               for _name, body in build.licence_files(textual))
    pillow = next(d for d in build.runtime_distributions()
                  if d.metadata["Name"].lower() == "pillow")
    if any("FreeType" in body for _name, body in build.licence_files(pillow)):
        assert "Portions of this software are copyright © The FreeType Project" in text


def test_workflow_ships_and_checks_the_notices():
    workflow = (ROOT / ".github" / "workflows" / "windows-exe.yml").read_text(encoding="utf-8")
    assert "dist/THIRD-PARTY-NOTICES.txt" in workflow
    assert "gh release create $tag dist/netzilla.exe dist/THIRD-PARTY-NOTICES.txt" in workflow
    assert "gh release upload $tag dist/netzilla.exe dist/THIRD-PARTY-NOTICES.txt" in workflow
    assert "$r.notices" in workflow
    assert "not endorsed or certified by the NVD" in workflow
