"""Credits: everything netzilla uses that other people made.

One list, shown three ways so the three can't drift apart:

  * SETTINGS -> CREDITS in the app (also Ctrl+P "Credits")
  * `netzilla --credits` on the command line (and at the end of
    `netzilla --licenses`, and of netzilla.exe's THIRD-PARTY-NOTICES.txt)
  * README.txt section 11 and README.md's Credits section

tests/test_v495.py checks that both READMEs carry every entry, that every
web service named in netzilla's code has an entry (`hosts`), and that every
library pip installs for netzilla has one (`dists`).

Where a source asks for particular words, its entry carries them, and so
does the tab that shows that source's answers: the NVD's notice on THREAT
and DISCOVERY, haveibeenpwned.com on CREDS, EOSL.ai on LIFECYCLE and DB-IP
on IP LOOKUP's anonymisation panel. The full licence texts are in
data/THIRD-PARTY-NOTICES.txt (`netzilla --licenses`).
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass

from rich.console import Group, RenderableType
from rich.text import Text


@dataclass(frozen=True)
class Credit:
    name: str
    used_for: str
    terms: str
    link: str = ""
    # Web hosts netzilla contacts or links to for this source.
    hosts: tuple[str, ...] = ()
    # Python distributions (as pip names them) this entry covers.
    dists: tuple[str, ...] = ()


@dataclass(frozen=True)
class Section:
    title: str
    intro: str
    credits: tuple[Credit, ...]


C = Credit  # brevity in the table below

SECTIONS: tuple[Section, ...] = (
    Section(
        "DATA THAT COMES WITH NETZILLA",
        "Files inside netzilla, used offline.",
        (
            C("bluetooth-numbers, by Koen Vervloesem",
              "Bluetooth company and service names (WIFI: BLUETOOTH, BT TRACKERS)",
              "MIT", "https://github.com/koenvervloesem/bluetooth-numbers"),
            C("Bluetooth Numbers Database, by Nordic Semiconductor",
              "the numbers bluetooth-numbers is built on",
              "BSD-3-Clause",
              "https://github.com/NordicSemiconductor/bluetooth-numbers-database"),
            C("IEEE Registration Authority",
              "who made a device, from its MAC address (MAC, LAN, WIFI, CAPTURE); "
              "netzilla --update-oui downloads a fresh copy",
              "the public MA-L, MA-M and MA-S registries",
              "https://standards-oui.ieee.org/", hosts=("standards-oui.ieee.org",)),
            C("JetBrains Mono, by the JetBrains Mono Project Authors",
              "the font of netzilla's own window and netzilla.exe",
              "SIL Open Font License 1.1 (data/fonts/OFL.txt)",
              "https://github.com/JetBrains/JetBrainsMono"),
        ),
    ),
    Section(
        "ONLINE SERVICES",
        "What you look up goes to these services, each under its own terms. "
        "Several free tiers are for personal or non-commercial use only: read "
        "their terms before using netzilla for work. netzilla is not affiliated "
        "with or endorsed by any of them.",
        (
            C("abuse.ch",
              "URLhaus, ThreatFox, MalwareBazaar, Feodo Tracker and SSLBL (THREAT); "
              "netzilla urlhaus and --update-urlhaus",
              "free Auth-Key; not-for-profit use under abuse.ch's terms; "
              "Feodo Tracker and SSLBL are CC0",
              "https://abuse.ch/terms-of-use/",
              hosts=("abuse.ch", "auth.abuse.ch", "urlhaus.abuse.ch",
                     "urlhaus-api.abuse.ch", "threatfox-api.abuse.ch",
                     "mb-api.abuse.ch", "feodotracker.abuse.ch", "sslbl.abuse.ch")),
            C("AbuseIPDB",
              "abuse reports for an address or a network (IP LOOKUP)",
              "free account; free plans are for non-commercial use",
              "https://www.abuseipdb.com/legal",
              hosts=("api.abuseipdb.com", "www.abuseipdb.com")),
            C("CISA",
              "the Known Exploited Vulnerabilities catalog (THREAT, DISCOVERY)",
              "CC0",
              "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
              hosts=("www.cisa.gov",)),
            C("Cloudflare",
              "RUN SPEED TEST (SPEED), DNS over HTTPS (DNS/WHOIS) and the NTP "
              "check's time server (DIAG)",
              "free, no account; Cloudflare's terms of use",
              "https://speed.cloudflare.com",
              hosts=("speed.cloudflare.com", "cloudflare-dns.com", "time.cloudflare.com")),
            C("crt.sh, by Sectigo",
              "Certificate Transparency search (SSL/TLS, THREAT)",
              "free", "https://crt.sh", hosts=("crt.sh",)),
            C("DB-IP",
              "the network and organisation in IPLogs' answers (IP LOOKUP)",
              "CC BY 4.0: IP Geolocation by DB-IP",
              "https://db-ip.com", hosts=("db-ip.com",)),
            C("endoflife.date",
              "software support dates (LIFECYCLE, netzilla software)",
              "MIT", "https://endoflife.date", hosts=("endoflife.date",)),
            C("EOSL.ai",
              "hardware end-of-sale and end-of-life dates (LIFECYCLE)",
              "credited and linked as EOSL.ai asks; 10 lookups a day without a key",
              "https://eosl.ai", hosts=("eosl.ai",)),
            C("FIRST",
              "EPSS exploit-probability scores (THREAT, DISCOVERY)",
              "free", "https://www.first.org/epss/", hosts=("api.first.org",)),
            C("Google Public DNS",
              "DNS over HTTPS (DNS/WHOIS)",
              "free", "https://developers.google.com/speed/public-dns",
              hosts=("dns.google",)),
            C("GreyNoise Community",
              "whether an address is scanning the internet (IP LOOKUP)",
              "free account: internal business or non-commercial use",
              "https://www.greynoise.io/terms",
              hosts=("api.greynoise.io", "viz.greynoise.io")),
            C("Have I Been Pwned",
              "the breach list and Pwned Passwords (CREDS)",
              "breach data from haveibeenpwned.com, CC BY 4.0",
              "https://haveibeenpwned.com",
              hosts=("haveibeenpwned.com", "api.pwnedpasswords.com")),
            C("IANA",
              "where a WHOIS lookup starts (DNS/WHOIS)",
              "public", "https://www.iana.org", hosts=("whois.iana.org",)),
            C("ip-api.com",
              "geolocation and your public address (IP LOOKUP, DISCOVERY, FLOW, DASH)",
              "free for non-commercial use, over plain HTTP",
              "https://ip-api.com/docs/legal", hosts=("ip-api.com",)),
            C("IPLogs",
              "the VPN, proxy and Tor check (IP LOOKUP)",
              "free, no key", "https://iplogs.com/terms", hosts=("iplogs.com",)),
            C("MAC Vendors",
              "a MAC's maker when the IEEE registry has none (MAC)",
              "free up to 1,000 a day; non-commercial use",
              "https://macvendors.com/terms-of-service",
              hosts=("api.macvendors.com", "macvendors.com")),
            C("NIST National Vulnerability Database",
              "CVE details (THREAT, DISCOVERY)",
              "This product uses the NVD API but is not endorsed or certified by the NVD.",
              "https://nvd.nist.gov", hosts=("services.nvd.nist.gov", "nvd.nist.gov")),
            C("Ookla Speedtest",
              "OOKLA TEST (SPEED), through Ookla's speedtest CLI or speedtest-cli, "
              "if you install one",
              "Ookla's licence: personal, non-commercial use, yours to accept",
              "https://www.speedtest.net/about/eula", hosts=("www.speedtest.net",)),
            C("OutageDeck",
              "live status of cloud and SaaS vendors (STATUS, netzilla status)",
              "free without an account; answers keep their source",
              "https://outagedeck.com/terms", hosts=("outagedeck.com",)),
            C("Quad9",
              "DNS over HTTPS (DNS/WHOIS)",
              "free", "https://www.quad9.net", hosts=("dns.quad9.net",)),
            C("Qualys SSL Labs",
              "SSL LABS GRADE (SSL/TLS)",
              "Qualys SSL Labs Terms of Use: non-commercial, and only sites you "
              "have permission to test",
              "https://www.ssllabs.com/about/terms.html",
              hosts=("api.ssllabs.com", "www.ssllabs.com")),
            C("RDAP: rdap.org and the registries it points to",
              "who holds a domain, an address or an AS (DNS/WHOIS, THREAT, DISCOVERY)",
              "each registry's terms", "https://rdap.org", hosts=("rdap.org",)),
            C("RIPEstat, by the RIPE NCC",
              "BGP routes, prefixes and AS data (BGP/ASN, DISCOVERY)",
              "free; commercial use needs the RIPE NCC's written permission",
              "https://stat.ripe.net", hosts=("stat.ripe.net",)),
            C("Shodan InternetDB",
              "open ports and known CVEs of an address (DISCOVERY)",
              "free for non-commercial use",
              "https://internetdb.shodan.io", hosts=("internetdb.shodan.io",)),
            C("Team Cymru",
              "IP-to-ASN mapping over DNS (BGP/ASN, DIAG; DISCOVERY when RIPEstat "
              "can't answer, FLOW in work mode)",
              "free", "https://www.team-cymru.com/ip-asn-mapping",
              hosts=("www.team-cymru.com", "asn.cymru.com")),
            C("VirusTotal",
              "reputation of addresses, domains, URLs and file hashes (IP LOOKUP, "
              "DNS/WHOIS, THREAT)",
              "free public API: not for commercial use",
              "https://www.virustotal.com",
              hosts=("www.virustotal.com", "docs.virustotal.com")),
        ),
    ),
    Section(
        "LIBRARIES",
        "netzilla is written in Python and built on these libraries. pip installs "
        "them beside netzilla; netzilla.exe carries them inside it, with their "
        "licence texts in its THIRD-PARTY-NOTICES.txt.",
        (
            C("Python, by the Python Software Foundation",
              "the language netzilla is written in", "PSF License",
              "https://www.python.org"),
            C("Textual, by Textualize", "the interface", "MIT",
              "https://github.com/Textualize/textual", dists=("textual",)),
            C("Rich, by Textualize", "styled text, panels and tables", "MIT",
              "https://github.com/Textualize/rich", dists=("rich",)),
            C("HTTPX and HTTP Core, by Encode", "every web request", "BSD-3-Clause",
              "https://www.python-httpx.org", dists=("httpx", "httpcore")),
            C("h11", "HTTP/1.1 for HTTP Core", "MIT",
              "https://github.com/python-hyper/h11", dists=("h11",)),
            C("AnyIO", "networking underneath HTTPX", "MIT",
              "https://github.com/agronholm/anyio", dists=("anyio",)),
            C("idna", "international domain names", "BSD-3-Clause",
              "https://github.com/kjd/idna", dists=("idna",)),
            C("certifi", "the certificate authorities HTTPS trusts", "MPL-2.0",
              "https://github.com/certifi/python-certifi", dists=("certifi",)),
            C("Pillow", "pixel graphs, the banner and the window's text", "MIT-CMU",
              "https://python-pillow.org", dists=("pillow",)),
            C("FreeType, inside Pillow",
              "draws the window's font",
              "FreeType License: portions of this software are copyright © The "
              "FreeType Project (www.freetype.org). All rights reserved.",
              "https://freetype.org"),
            C("bleak", "Bluetooth (WIFI: BLUETOOTH, BT TRACKERS)", "MIT",
              "https://github.com/hbldh/bleak", dists=("bleak",)),
            C("dbus-fast", "bleak's way to BlueZ on Linux", "MIT",
              "https://github.com/bluetooth-devices/dbus-fast", dists=("dbus-fast",)),
            C("PyWinRT", "bleak on Windows (winrt-runtime and the winrt-Windows "
              "packages)", "MIT", "https://github.com/pywinrt/pywinrt",
              dists=("winrt-runtime",)),
            C("PyObjC", "bleak on macOS (pyobjc-core and the pyobjc-framework "
              "packages)", "MIT", "https://github.com/ronaldoussoren/pyobjc",
              dists=("pyobjc-core",)),
            C("markdown-it-py, mdit-py-plugins and mdurl, by Executable Books",
              "Markdown, for Rich and Textual", "MIT",
              "https://github.com/executablebooks/markdown-it-py",
              dists=("markdown-it-py", "mdit-py-plugins", "mdurl")),
            C("linkify-it-py", "links in Markdown, for Textual", "MIT",
              "https://github.com/tsutsu3/linkify-it-py",
              dists=("linkify-it-py", "uc-micro-py")),
            C("Pygments", "syntax colours, for Rich and Textual", "BSD-2-Clause",
              "https://pygments.org", dists=("pygments",)),
            C("platformdirs", "where Textual keeps its files", "MIT",
              "https://github.com/tox-dev/platformdirs", dists=("platformdirs",)),
            C("typing_extensions", "newer typing features on older Pythons",
              "PSF-2.0", "https://github.com/python/typing_extensions",
              dists=("typing-extensions",)),
            C("tomli", "reads config.toml on Python 3.10", "MIT",
              "https://github.com/hukkin/tomli", dists=("tomli",)),
            C("exceptiongroup and async-timeout",
              "for AnyIO and bleak on Python 3.10", "MIT and Apache-2.0",
              "https://github.com/agronholm/exceptiongroup",
              dists=("exceptiongroup", "async-timeout")),
            C("speedtest-cli, if you install it", "OOKLA TEST without Ookla's own CLI",
              "Apache-2.0", "https://github.com/sivel/speedtest-cli",
              dists=("speedtest-cli",)),
            C("Tcl/Tk", "netzilla's own window, through Python's tkinter",
              "Tcl/Tk licence (BSD-style)", "https://www.tcl-lang.org"),
            C("OpenSSL", "HTTPS, inside Python", "Apache-2.0",
              "https://www.openssl.org"),
            C("SQLite", "the answer cache, inside Python", "public domain",
              "https://sqlite.org"),
            C("PyInstaller", "builds netzilla.exe; its bootloader is inside it",
              "GPL-2.0 with the bootloader exception", "https://pyinstaller.org"),
        ),
    ),
    Section(
        "TOOLS IT RUNS, IF YOU HAVE THEM",
        "netzilla runs these programs when they are installed. They are not part "
        "of netzilla: they come with your system or your package manager, each "
        "under its own licence.",
        (
            C("ping, traceroute, tracepath and mtr", "reachability and paths (DIAG, DASH)",
              "your system's"),
            C("dig (BIND) and whois", "DNS and WHOIS (DNS/WHOIS, BGP/ASN)",
              "your system's"),
            C("openssl", "OPENSSL HANDSHAKE (SSL/TLS)", "your system's"),
            C("ip, ss, iw, nmcli, arp and arping", "interfaces, Wi-Fi and the LAN "
              "(INT, WIFI, LAN)", "your system's"),
            C("bluetoothctl (BlueZ)", "Bluetooth on Linux (WIFI)", "your system's"),
            C("tshark (Wireshark) and tcpdump; Npcap on Windows", "CAPTURE and FLOW",
              "your system's", "https://www.wireshark.org",
              hosts=("www.wireshark.org", "npcap.com")),
            C("snmpget and snmpbulkwalk (Net-SNMP)", "SNMP polls (LAN)", "your system's"),
            C("iftop, vnstat and bmon", "bandwidth views (INT)", "your system's"),
            C("xclip, xsel and wl-copy; pbcopy and clip.exe",
              "F4's copy to the clipboard", "your system's"),
            C("netsh and route; system_profiler and networksetup",
              "the same jobs on Windows and on macOS", "your system's"),
        ),
    ),
)

del C

INTRO = (
    "netzilla is released under the MIT License, and it is built on other "
    "people's work. These are the data, services, libraries and tools it uses, "
    "with the licence or terms each comes under. netzilla --licenses prints "
    "the licence texts."
)


def all_credits() -> list[Credit]:
    return [credit for section in SECTIONS for credit in section.credits]


def covered_hosts() -> set[str]:
    return {host.lower() for credit in all_credits() for host in credit.hosts}


def covered_dists() -> set[str]:
    return {dist.lower() for credit in all_credits() for dist in credit.dists}


# ------------------------------------------------------------------ text
def text(width: int = 79, indent: str = "") -> str:
    """The credits as plain text: `netzilla --credits`, README.txt and the
    end of THIRD-PARTY-NOTICES.txt."""
    out: list[str] = []

    def para(words: str, lead: str) -> None:
        out.extend(textwrap.wrap(words, width=width - len(indent), initial_indent=lead,
                                 subsequent_indent=lead, break_on_hyphens=False,
                                 break_long_words=False) or [lead])

    para(INTRO, "")
    for section in SECTIONS:
        out += ["", "", section.title, "-" * len(section.title)]
        para(section.intro, "")
        out.append("")
        for credit in section.credits:
            para(credit.name, "  ")
            para(credit.used_for, "      ")
            para(credit.terms, "      ")
            if credit.link:
                out.append("      " + credit.link)
    return "\n".join((indent + line).rstrip() for line in out) + "\n"


def markdown() -> str:
    """The credits as Markdown tables, for README.md."""
    out = [INTRO.replace("netzilla --licenses", "`netzilla --licenses`")]
    for section in SECTIONS:
        out += ["", f"**{section.title.capitalize()}.** {section.intro}", "",
                "| Credit | Used for | Licence or terms |", "| --- | --- | --- |"]
        for credit in section.credits:
            name = f"[{credit.name}]({credit.link})" if credit.link else credit.name
            out.append(f"| {_cell(name)} | {_cell(credit.used_for)} | "
                       f"{_cell(credit.terms)} |")
    return "\n".join(out) + "\n"


def _cell(value: str) -> str:
    return value.replace("|", "\\|")


# ---------------------------------------------------------------- in app
def renderable(palette) -> RenderableType:
    """The credits as themed panels, for SETTINGS -> CREDITS: one panel per
    section, each source's link under its name (clickable where the
    terminal supports links)."""
    from rich.panel import Panel
    from rich.table import Table

    from .colours import style_cell
    from .render import PANEL_BOX

    parts: list[RenderableType] = [Text(INTRO, style=palette.foreground), Text("")]
    for section in SECTIONS:
        # A blank line after each source keeps its name, link and terms
        # together.
        table = Table(box=None, expand=True, show_edge=False, pad_edge=False,
                      padding=(0, 1, 1, 0), header_style=f"bold {palette.accent}")
        table.add_column("CREDIT", ratio=5, overflow="fold")
        table.add_column("USED FOR", ratio=5, overflow="fold")
        table.add_column("LICENCE OR TERMS", ratio=4, overflow="fold")
        for credit in section.credits:
            who = Text(credit.name, style=f"bold {palette.foreground}")
            if credit.link:
                who.append("\n")
                who.append_text(style_cell("link", credit.link, palette.foreground,
                                           palette.muted) or Text(credit.link))
            table.add_row(who, Text(credit.used_for, style=palette.foreground),
                          Text(credit.terms, style=palette.foreground))
        parts.append(Panel(
            Group(Text(section.intro, style=palette.muted), Text(""), table),
            title=Text(f" {section.title} ", style=f"bold {palette.primary}"),
            title_align="left",
            subtitle=Text(f" {len(section.credits)} entries ", style=palette.muted),
            subtitle_align="right",
            border_style=palette.secondary,
            box=PANEL_BOX,
            padding=(0, 1),
        ))
        parts.append(Text(""))
    return Group(*parts)


__all__ = ["Credit", "INTRO", "SECTIONS", "Section", "all_credits", "covered_dists",
           "covered_hosts", "markdown", "renderable", "text"]
