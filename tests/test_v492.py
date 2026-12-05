"""Tests for netzilla 4.9.2: every control checked against what it does and
what its card says.

  * OPENSSL HANDSHAKE falls back to Python's own TLS when openssl is missing,
    instead of showing "not installed" as the server's answer
  * QUICK CHECK and OPENSSL HANDSHAKE take an IP address (switches,
    firewalls, printers); SSL LABS and CERT SEARCH say why they need a name
  * RESOLVER CHECK no longer calls "nobody answered" a disagreement, and
    names a resolver that failed
  * CONFIG ANALYSE no longer lists "protocol" as an err-disabled port
  * SEARCH FAMILIES matches every word typed: its own example, catalyst 3850,
    found nothing
  * SYSLOG CATCH checks REFRESH EVERY before it opens its port, so a typo no
    longer holds the port until netzilla quits
  * RIPE WHOIS takes a prefix as its card says, needs no route, and shows the
    route objects its card promises
  * the URLhaus fallback reason is never cut off in the middle of a URL
  * SETTINGS: the drop-downs follow T, Ctrl+T and Ctrl+P, so SAVE SETTINGS
    keeps the theme on screen; Enter in a box saves; TEST KEYS tests the NVD
    key too
  * help cards that said something their button does not do

Nothing here touches the network: HTTP is answered by a mock transport.
"""

from __future__ import annotations

import asyncio
import pathlib
import socket

import httpx
import pytest

from netzilla import __version__, clipboard

ROOT = pathlib.Path(__file__).resolve().parent.parent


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
    """Fill a tab's boxes, run one of its buttons, return what it shows."""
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


def _flat(text: str) -> str:
    return " ".join(text.split())


# ----------------------------------------------------------- version
def test_version_is_492():
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    assert __version__ == "4.9.2"
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["version"] == __version__


def test_docs_name_492():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    assert " netzilla 4.9.2\n" in readme_txt
    assert " 4.9.2 — " in readme_txt
    assert "netzilla-4.9.2.tar.gz" in readme_txt
    assert "netzilla-4.9.1.tar.gz" not in readme_txt
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Version 4.9.2." in readme_md and "**4.9.2**" in readme_md
    friend = (ROOT / "INSTALL-FOR-FRIEND.txt").read_text(encoding="utf-8")
    assert "Installing netzilla 4.9.2" in friend
    assert "netzilla-4.9.2-friend.tar.gz" in friend
    assert "4.9.1" not in friend


# ---------------------------------------------------------- SSL / TLS
def test_openssl_probe_hands_back_a_missing_openssl(monkeypatch):
    from netzilla.local import tls_quick
    from netzilla.local.runner import CommandResult

    async def no_openssl(argv, **kwargs):
        return CommandResult(False, "", "'openssl' is not installed on this system.",
                             " ".join(argv), missing_tool="openssl")

    monkeypatch.setattr(tls_quick, "run", no_openssl)
    result = asyncio.run(tls_quick.openssl_probe("example.com"))
    assert result.missing_tool == "openssl" and not result.ok


def test_openssl_handshake_without_openssl_uses_python_tls(tmp_path, monkeypatch):
    from netzilla.local import tls_quick
    from netzilla.local.runner import CommandResult

    async def no_openssl(argv, **kwargs):
        return CommandResult(False, "", "'openssl' is not installed on this system.",
                             " ".join(argv), missing_tool="openssl")

    def fake_cert(host, port=443, timeout=10.0):
        return {"host": host, "port": port, "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384", "cipher_bits": 256,
                "subject_cn": host, "verified": True}

    monkeypatch.setattr(tls_quick, "run", no_openssl)
    monkeypatch.setattr(tls_quick, "inspect_certificate", fake_cert)

    async def script(app, pilot):
        return await _press(app, pilot, "tls", "openssl", host="example.com", port="443")

    text = _flat(_run(_app(tmp_path), script))
    assert "Protocol version: TLSv1.3" in text
    assert "Python's TLS (openssl is not installed" in text
    assert "is not installed on this system" not in text.split("TLS HANDSHAKE")[-1].split("local ·")[0]


def test_openssl_sends_no_sni_for_an_address(monkeypatch):
    from netzilla.local import tls_quick
    from netzilla.local.runner import CommandResult

    seen = []

    async def fake_run(argv, **kwargs):
        seen.append(list(argv))
        return CommandResult(True, "CONNECTION ESTABLISHED", "", " ".join(argv))

    monkeypatch.setattr(tls_quick, "run", fake_run)
    asyncio.run(tls_quick.openssl_probe("192.168.1.1", 8443))
    asyncio.run(tls_quick.openssl_probe("2001:db8::1"))
    asyncio.run(tls_quick.openssl_probe("example.com"))
    assert seen[0][:4] == ["openssl", "s_client", "-connect", "192.168.1.1:8443"]
    assert "-servername" not in seen[0]
    assert "[2001:db8::1]:443" in seen[1] and "-servername" not in seen[1]
    assert seen[2][seen[2].index("-servername") + 1] == "example.com"
    assert tls_quick.host_port("2001:db8::1", 443) == "[2001:db8::1]:443"
    assert tls_quick.is_ip("10.0.0.1") and not tls_quick.is_ip("example.com")


def test_quick_check_takes_an_ip_and_the_name_only_buttons_say_why(tmp_path, monkeypatch):
    from netzilla.local import tls_quick

    asked = []

    def fake_cert(host, port=443, timeout=10.0):
        asked.append((host, port))
        return {"host": host, "port": port, "protocol": "TLSv1.2", "verified": False,
                "error": "Certificate verification failed: self-signed certificate",
                "sha256_fingerprint": "AB:CD"}

    monkeypatch.setattr(tls_quick, "inspect_certificate", fake_cert)

    async def script(app, pilot):
        quick = await _press(app, pilot, "tls", "quick", host="192.168.1.1", port="443")
        labs = await _press(app, pilot, "tls", "labs", host="192.168.1.1")
        certs = await _press(app, pilot, "tls", "certs", host="192.168.1.1")
        bad = await _press(app, pilot, "tls", "quick", host="not a host!")
        blank = await _press(app, pilot, "tls", "quick", host="")
        return quick, labs, certs, bad, blank

    quick, labs, certs, bad, blank = (_flat(t) for t in _run(_app(tmp_path), script))
    assert asked == [("192.168.1.1", 443)]
    assert "Certificate — 192.168.1.1:443".upper() in quick.upper()
    assert "INVALID INPUT" not in quick.upper()
    assert "SSL Labs grades public hostnames, not IP addresses" in labs
    assert "Certificate Transparency logs are searched by name" in certs
    assert "is not a hostname or an IP address" in bad
    assert "Type a hostname" in blank


# ----------------------------------------------------- RESOLVER CHECK
def _answer(status=0, data=("93.184.215.14",)):
    from netzilla.clients import doh

    return doh.normalise_answer(
        {"Status": status, "Answer": [{"data": d} for d in data]}, "A")


def test_resolver_consensus_is_honest_about_failures():
    from netzilla.clients import doh

    failed = {"error": "Network error: ConnectError", "answers": []}
    none = {"resolvers": {"Cloudflare": failed, "Google": failed, "Quad9": failed}}
    agree, text = doh.consensus(none)
    assert not agree and "No resolver answered" in text
    assert doh.answered(none) == []

    one = {"resolvers": {"Cloudflare": failed, "Google": _answer(), "Quad9": failed}}
    agree, text = doh.consensus(one)
    assert not agree and "Only Google answered" in text

    two = {"resolvers": {"Cloudflare": _answer(), "Google": _answer(), "Quad9": failed}}
    agree, text = doh.consensus(two)
    assert agree and "The 2 resolvers that answered agree (Quad9 did not answer)" in text

    every = {"resolvers": {"Cloudflare": _answer(), "Google": _answer(), "Quad9": _answer()}}
    assert doh.consensus(every) == (True, "All resolvers agree.")

    # SERVFAIL from one and NXDOMAIN from another are both empty, not the same.
    split = {"resolvers": {"Cloudflare": _answer(2, ()), "Google": _answer(3, ())}}
    assert not doh.consensus(split)[0]


def test_resolver_check_offline_does_not_cry_hijack(tmp_path):
    async def script(app, pilot):
        return await _press(app, pilot, "dns", "resolver", target="example.com")

    text = _flat(_run(_app(tmp_path), script)).upper()
    assert "NO RESOLVER ANSWERED" in text
    assert "RESOLVERS DISAGREE" not in text


def test_resolver_check_with_one_answer_explains(tmp_path, monkeypatch):
    def handler(request):
        if request.url.host == "dns.google":
            return httpx.Response(200, json={"Status": 0, "Answer": [
                {"name": "example.com.", "type": 1, "data": "93.184.215.14"}]})
        return httpx.Response(503)

    _mock_http(monkeypatch, handler)

    async def script(app, pilot):
        return await _press(app, pilot, "dns", "resolver", target="example.com")

    text = _flat(_run(_app(tmp_path, offline=False, start_tab="dns"), script)).upper()
    assert "ONLY GOOGLE ANSWERED" in text
    assert "TOO FEW ANSWERS TO COMPARE" in text and "RESOLVERS DISAGREE" not in text


# ------------------------------------------------------------- CONFIG
def test_err_disabled_lists_ports_not_protocol():
    from netzilla.local.confparse import err_disabled

    text = ("GigabitEthernet0/1 is up, line protocol is up\n"
            "GigabitEthernet0/2 is down, line protocol is down (err-disabled)\n"
            "FastEthernet0/5 is down (err-disabled)\n"
            "  Fa0/7 is down (err-disabled)\n")
    assert err_disabled(text) == ["GigabitEthernet0/2", "FastEthernet0/5", "Fa0/7"]


# ---------------------------------------------------------- LIFECYCLE
FAMILIES = [
    {"slug": "cisco-catalyst-3850", "vendor": "Cisco", "series": "3850 Series",
     "category": "Switch"},
    {"slug": "juniper-ex4300", "vendor": "Juniper", "series": "EX4300", "category": "Switch"},
    {"slug": "fortinet-fortigate-60e", "vendor": "Fortinet", "series": "FortiGate 60E",
     "category": "Firewall"},
    {"slug": "palo-alto-pa-220", "vendor": "Palo Alto", "series": "PA-220",
     "category": "Firewall"},
    {"slug": "f5-firepass-1200-1220", "vendor": "F5", "series": "FirePass 1200 / 1220",
     "category": "VPN"},
    {"slug": "lenovo-system-x3850", "vendor": "Lenovo", "series": "System x3850",
     "category": "Server"},
]


def test_family_search_matches_every_word():
    from netzilla.clients.eosl import search_families

    def slugs(term):
        return [f["slug"] for f in search_families(FAMILIES, term)]

    assert slugs("catalyst 3850") == ["cisco-catalyst-3850"]
    assert slugs("3850 cisco") == ["cisco-catalyst-3850"]
    assert slugs("Catalyst  3850") == ["cisco-catalyst-3850"]
    assert slugs("pa-220") == ["palo-alto-pa-220"]           # not FirePass 1220
    assert slugs("palo alto pa-220") == ["palo-alto-pa-220"]
    assert set(slugs("3850")) == {"cisco-catalyst-3850", "lenovo-system-x3850"}
    assert slugs("   ") == []


def test_family_search_card_examples_all_find_something():
    from netzilla.clients.eosl import search_families
    from netzilla.help import get_help

    card = get_help("LifecyclePane", "search", "linux")
    for target in card.targets:
        assert search_families(FAMILIES, target), target


# ------------------------------------------------------------- SYSLOG
def _free_udp_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("0.0.0.0", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def test_syslog_typo_in_refresh_every_leaves_the_port_free(tmp_path):
    port = _free_udp_port()

    async def script(app, pilot):
        return await _press(app, pilot, "lan", "syslog", target=str(port), secs="5",
                            every="abc")

    text = _flat(_run(_app(tmp_path), script))
    assert "REFRESH EVERY" in text
    again = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        again.bind(("0.0.0.0", port))        # raised "Address already in use" in 4.9.1
    finally:
        again.close()


def test_syslog_checks_every_input_before_opening(tmp_path, monkeypatch):
    from netzilla.local import syslog

    opened = []

    class Recorder(syslog.SyslogCollector):
        async def start(self):
            opened.append(self.port)
            raise OSError("not in tests")

    monkeypatch.setattr(syslog, "SyslogCollector", Recorder)

    async def script(app, pilot):
        await _press(app, pilot, "lan", "syslog", target="1514", secs="5", every="0.01")
        bad_secs = await _press(app, pilot, "lan", "syslog", target="1514", secs="2", every="")
        good = await _press(app, pilot, "lan", "syslog", target="1514", secs="5", every="")
        return bad_secs, good

    bad_secs, good = _run(_app(tmp_path), script)
    assert "between 5 and 300" in _flat(bad_secs)
    assert opened == [1514]                  # only the run with good input opened it
    assert "UDP/1514 UNAVAILABLE" in _flat(good).upper()


# -------------------------------------------------------- RIPE WHOIS
WHOIS_PAYLOAD = {"status": "ok", "data": {
    "records": [[{"key": "inetnum", "value": "193.0.0.0 - 193.0.7.255"},
                 {"key": "netname", "value": "RIPE-NCC"}]],
    "irr_records": [[{"key": "route", "value": "193.0.0.0/21"},
                     {"key": "origin", "value": "3333"},
                     {"key": "mnt-by", "value": "RIPE-NCC-MNT"}]],
}}


def test_ripe_whois_takes_a_prefix_and_shows_route_objects(tmp_path, monkeypatch):
    asked = []

    def handler(request):
        asked.append((request.url.path, request.url.params.get("resource")))
        if request.url.path.endswith("/whois/data.json"):
            if request.url.params.get("resource") == "198.51.100.0/24":
                return httpx.Response(200, json={"status": "ok", "data": {
                    "records": [], "irr_records": []}})
            return httpx.Response(200, json=WHOIS_PAYLOAD)
        return httpx.Response(500)

    _mock_http(monkeypatch, handler)

    async def script(app, pilot):
        prefix = await _press(app, pilot, "bgp", "whois", resource="193.0.0.5/21")
        asn = await _press(app, pilot, "bgp", "whois", resource="3333")
        empty = await _press(app, pilot, "bgp", "whois", resource="198.51.100.0/24")
        bad = await _press(app, pilot, "bgp", "whois", resource="not-a-thing")
        return prefix, asn, empty, bad

    prefix, asn, empty, bad = (_flat(t) for t in
                               _run(_app(tmp_path, offline=False, start_tab="bgp"), script))
    whois_calls = [r for p, r in asked if p.endswith("/whois/data.json")]
    assert whois_calls[:2] == ["193.0.0.0/21", "AS3333"]
    # No routing lookup first: WHOIS objects exist for unrouted space too.
    assert all(p.endswith("/whois/data.json") for p, _ in asked)
    assert "ROUTE OBJECT (IRR)" in prefix.upper() and "ORIGIN 3333" in prefix.upper()
    assert "NETNAME RIPE-NCC" in prefix.upper()
    assert "ROUTE OBJECT (IRR)" in asn.upper()
    assert "NO WHOIS OBJECTS" in empty.upper()
    assert "is not an IP address, a prefix" in bad


# ---------------------------------------------------------- URLhaus
def test_urlhaus_fallback_reason_keeps_the_whole_url():
    from netzilla.clients.urlhaus import _first_line

    reason = ("No abuse.ch Auth-Key configured. Add one on the SETTINGS tab "
              "(free at https://auth.abuse.ch/).")
    assert _first_line(reason) == reason
    long = "word " * 60
    cut = _first_line(long)
    assert cut.endswith(" …") and len(cut) <= 142 and "wor …" not in cut
    assert _first_line("Network error: ConnectError") == "Network error: ConnectError."
    assert _first_line(None) == "error."


# ----------------------------------------------------------- SETTINGS
def test_settings_dropdowns_follow_t_and_save_keeps_the_theme(tmp_path):
    from textual.widgets import Button, Select

    async def script(app, pilot):
        await app.action_show_tab("settings")
        await pilot.pause()
        pane = app._active_pane()
        app.screen.set_focus(None)
        await pilot.press("t")
        await pilot.pause()
        shown = app.config_obj.theme
        theme_select = pane.query_one("#theme-select", Select).value
        app._palette_graphics("text")
        await pilot.pause()
        graphics_select = pane.query_one("#graphics-select", Select).value
        await pilot.click(pane.query_one("#act-save", Button))
        await pilot.pause()
        return shown, theme_select, graphics_select

    app = _app(tmp_path)
    shown, theme_select, graphics_select = _run(app, script)
    assert shown != "phosphor-green" and theme_select == shown
    assert graphics_select == "text"
    saved = (tmp_path / "config.toml").read_text(encoding="utf-8")
    assert f'"{shown}"' in saved


def test_enter_in_a_settings_box_saves(tmp_path):
    from textual.widgets import Input

    async def script(app, pilot):
        await app.action_show_tab("settings")
        await pilot.pause()
        box = app._active_pane().query_one("#in-timeout", Input)
        box.value = "33"
        box.focus()
        await pilot.press("enter")
        await pilot.pause()
        return app.services.config.timeout_seconds

    assert _run(_app(tmp_path), script) == 33.0
    assert "33" in (tmp_path / "config.toml").read_text(encoding="utf-8")


@pytest.mark.parametrize("key, verdict", [("good-test-key", "WORKING"),
                                          ("bad-test-key", "KEY REJECTED (HTTP 404)")])
def test_test_keys_checks_the_nvd_key(tmp_path, monkeypatch, key, verdict):
    from textual.widgets import Button, Input

    def handler(request):
        if request.url.host == "services.nvd.nist.gov":
            if request.headers.get("apiKey") == "good-test-key":
                return httpx.Response(200, json={"totalResults": 1, "vulnerabilities": [
                    {"cve": {"id": "CVE-2021-44228"}}]})
            return httpx.Response(404)
        return httpx.Response(500)

    _mock_http(monkeypatch, handler)

    async def script(app, pilot):
        await app.action_show_tab("settings")
        await pilot.pause()
        pane = app._active_pane()
        pane.query_one("#cred-nvd_api_key", Input).value = key
        await pilot.click(pane.query_one("#act-test", Button))
        await _settle(app, pilot, pane)
        for _ in range(40):
            text = clipboard.pane_text(pane)
            if "CREDENTIAL TEST" in text.upper():
                return text
            await pilot.pause(0.05)
        return clipboard.pane_text(pane)

    text = _flat(_run(_app(tmp_path, offline=False, start_tab="settings"), script))
    row = text.split("NVD", 1)[1][:120]
    assert verdict in row
    assert "AbuseIPDB — no credential set" in text


# ------------------------------------------------------------- cards
def test_record_cards_list_every_type_asked_for():
    from netzilla.help import get_help
    from netzilla.local.dns_whois import RECORD_TYPES

    for system in ("linux", "windows"):
        usage = get_help("DNSWhoisPane", "records", system).usage
        for rtype in RECORD_TYPES:
            assert rtype in usage.replace(",", " ").split(), (system, rtype)


def test_lan_cards_give_each_seconds_default():
    from netzilla.help import get_help
    from netzilla.screens.lan import LANPane

    for action, default in (("dhcp", 5), ("dupip", 8), ("snmp", 5), ("syslog", 20)):
        for system in ("linux", "windows", "macos"):
            assert f"blank = {default})" in _flat(get_help("LANPane", action, system).usage), \
                (action, system)
    secs = next(f for f in LANPane.FIELDS if f.key == "secs")
    assert secs.placeholder == "blank = default"


def test_cards_match_what_the_buttons_do():
    from netzilla.help import get_help

    hash_win = get_help("ThreatIntelPane", "hash", "windows")
    hash_mac = get_help("ThreatIntelPane", "hash", "macos")
    assert "certutil -hashfile" in hash_win.usage and "Tilix" not in (hash_win.note or "")
    assert "shasum -a 256" in hash_mac.usage and "Tilix" not in (hash_mac.note or "")
    assert "Linux-only" not in (get_help("FlowPane", "intensity", "linux").note or "")
    assert "first" in get_help("IPLookupPane", "full", "linux").usage
    assert "an IP" in get_help("SSLTLSPane", "quick", "linux").usage
    assert "not IPs" in get_help("SSLTLSPane", "labs", "linux").usage
    assert "Python's own TLS" in get_help("SSLTLSPane", "openssl", "linux").note
    assert "Without it" in get_help("DNSWhoisPane", "whois", "linux").note
    whois = get_help("BGPPane", "whois", "linux")
    assert "prefix" in whois.usage and any("/21" in t for t in whois.targets)
