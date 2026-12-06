"""Work mode: the free services whose terms are for personal or
non-commercial use, switched off together.

Several free tiers netzilla uses may not be used for work (README.txt
section 6). With work mode on, netzilla doesn't contact them, doesn't answer
from what it cached from them earlier, and says so where their answers would
have been. Everything else keeps working: the local tools, and the other
online sources under their own terms (README.txt section 11), among them
GreyNoise Community (internal business use), abuse.ch's Feodo Tracker and
SSLBL (CC0, commercial use allowed), Team Cymru, the NVD, CISA KEV and
Cloudflare's speed test.

Work mode is switched on SETTINGS (F2, under BEHAVIOUR; saved as
`work_mode = true` under [general] in config.toml), from the command palette
(Ctrl+P "Work mode"), or for one run with `netzilla --work-mode`.

Services.fetch() refuses the sources below before it looks in the cache,
and the clients that check a key first, or answer from data kept on this
machine (the URLhaus snapshot, SSL Labs' stored assessments), ask
Services.work_mode_block() first, so no path reaches them.
"""

from __future__ import annotations

from dataclasses import dataclass

PREFIX = "Off in work mode:"
HINT = "Work mode is switched on SETTINGS (F2), under BEHAVIOUR."


@dataclass(frozen=True)
class Service:
    name: str                  # as the user knows it
    sources: tuple[str, ...]   # the Services.fetch() source keys it covers
    terms: str                 # why it is off, as one sentence without its full stop
    link: str                  # where its terms are
    stops: str                 # what in netzilla stops while work mode is on


SERVICES: tuple[Service, ...] = (
    Service("IP-API", ("ip-api",),
            "IP-API's free service is for non-commercial use only",
            "https://ip-api.com/docs/legal",
            "geolocation on IP LOOKUP, DISCOVERY and FLOW, and your public "
            "address on DASH"),
    Service("VirusTotal", ("virustotal",),
            "VirusTotal's public API must not be used in commercial products or "
            "business workflows",
            "https://docs.virustotal.com/reference/public-vs-premium-api",
            "verdicts for addresses, domains, URLs and file hashes, and SUBMIT "
            "URL TO VT"),
    Service("AbuseIPDB", ("abuseipdb", "abuseipdb-block"),
            "AbuseIPDB's free plans are for non-commercial use",
            "https://www.abuseipdb.com/legal",
            "abuse reports and the /24 block check on IP LOOKUP"),
    Service("URLhaus, ThreatFox and MalwareBazaar (abuse.ch)",
            ("urlhaus", "threatfox", "malwarebazaar"),
            "abuse.ch gives URLhaus, ThreatFox and MalwareBazaar free for "
            "not-for-profit use; for-profit use may need a paid subscription",
            "https://abuse.ch/terms-of-use/",
            "URLhaus (live and your offline snapshot), ThreatFox and "
            "MalwareBazaar on THREAT"),
    Service("Shodan InternetDB", ("shodan-idb",),
            "Shodan InternetDB is free for non-commercial use",
            "https://internetdb.shodan.io",
            "open ports and known CVEs on DISCOVERY"),
    Service("RIPEstat", ("ripestat",),
            "RIPEstat's commercial use needs the RIPE NCC's written permission",
            "https://stat.ripe.net",
            "RIPEstat's routing data on BGP/ASN and DISCOVERY (BGP/ASN's LOOK UP "
            "answers from Team Cymru instead)"),
    Service("MAC Vendors", ("macvendors",),
            "MAC Vendors' free API is for non-commercial use",
            "https://macvendors.com/terms-of-service",
            "MAC's online fallback (the IEEE registry inside netzilla still "
            "answers)"),
    Service("Qualys SSL Labs", ("ssllabs",),
            "Qualys SSL Labs is for non-commercial use only",
            "https://www.ssllabs.com/about/terms.html",
            "SSL LABS GRADE on SSL/TLS (the local TLS checks still work)"),
    Service("Ookla Speedtest", ("ookla",),
            "Ookla's Speedtest licence is for personal, non-commercial use",
            "https://www.speedtest.net/about/eula",
            "OOKLA TEST on SPEED (RUN SPEED TEST, Cloudflare's, still works)"),
)

_BY_SOURCE = {source: service for service in SERVICES for source in service.sources}

# The source each key's service is reached by, so a key that work mode makes
# useless says so (SETTINGS -> TEST KEYS, DASH's API KEYS panel).
CREDENTIAL_SOURCES = {
    "abuseipdb_api_key": "abuseipdb",
    "virustotal_api_key": "virustotal",
    "abusech_auth_key": "urlhaus",
}


def service_for(source: str) -> Service | None:
    """The work-mode service a Services.fetch() source key belongs to."""
    return _BY_SOURCE.get(source)


def message(service: Service) -> str:
    return f"{PREFIX} {service.terms}.\nTerms: {service.link}\n{HINT}"


def is_block(value) -> bool:
    """Whether an error message, or an ApiResult, is work mode's refusal."""
    if value is None:
        return False
    meta = getattr(value, "meta", None)
    if isinstance(meta, dict) and meta.get("work_mode"):
        return True
    text = getattr(value, "error", value)
    return isinstance(text, str) and PREFIX in text


_TITLE_TAILS = (" — using fallback", " - using fallback", " — unavailable",
                " - unavailable", " unavailable")


def panel_title(title: str) -> str:
    """'AbuseIPDB unavailable' -> 'AbuseIPDB — off in work mode'."""
    base = (title or "").strip()
    trimmed = True
    while trimmed:
        trimmed = False
        for tail in _TITLE_TAILS:
            if base.lower().endswith(tail):
                base = base[: -len(tail)].rstrip()
                trimmed = True
    return f"{base or 'Service'} — off in work mode"


def summary_lines() -> list[str]:
    """One line per service: what work mode turns off, and why."""
    return [f"{service.name}: {service.terms} ({service.link})" for service in SERVICES]


def names() -> str:
    """The services, comma-separated, for a sentence."""
    return ", ".join(service.name for service in SERVICES)


# A few words each, for a message that has one line to itself (SETTINGS).
_SHORT = {
    "URLhaus, ThreatFox and MalwareBazaar (abuse.ch)": "URLhaus, ThreatFox, MalwareBazaar",
    "Shodan InternetDB": "InternetDB",
    "Qualys SSL Labs": "SSL Labs",
    "Ookla Speedtest": "Ookla",
}


def short_names() -> str:
    """'IP-API, VirusTotal, ... and Ookla', short enough for one line."""
    return and_list(_SHORT.get(service.name, service.name) for service in SERVICES)


def and_list(items) -> str:
    """'A', 'A and B', 'A, B and C': the services a panel left out."""
    items = [str(item) for item in items]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]
