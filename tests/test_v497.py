"""Tests for netzilla 4.9.7: every program netzilla runs, in the install steps.

  * README.txt 3a, README.md and INSTALL-FOR-FRIEND.txt install every program
    netzilla runs on Linux in one apt command, and it is the same list in all
    three: the Linux packages of hostos.PACKAGES (the table every "not
    installed" message is built from), less the few that are only fallbacks
    or come with every Mint and Ubuntu desktop, plus xclip (F4) and
    python3-tk (--window). README.txt 3a and README.md say what each is for
  * dig's package is bind9-dnsutils and arping's is iputils-arping (which
    sends ARP without root), in the docs and in the app's own hints: DIAG's
    TOOL CHECK and its "not installed" messages, DNS/WHOIS, the help cards,
    and DUP-IP WATCH, which now says how to add arping when it has none
  * macOS adds arping and python-tk; Windows names OpenSSL's and Wireshark's
    winget ids
  * README.md installs with git clone, and says a release's Source code
    archive unpacks to netzilla-X.Y.Z/
  * Ookla's Speedtest CLI only by a link to Ookla's own page, with its licence
    the user's to accept (no install script piped into a shell); Npcap's free
    licence covers five computers, and the Windows steps say so
  * the credits name the clipboard tools F4 runs

Nothing here touches the network or runs a tool: every pane's outside calls
are replaced, and the operating system is set through hostos.NAME.
"""

from __future__ import annotations

import asyncio
import io
import pathlib
import re

from rich.console import Console

from netzilla import __version__, credits, hostos

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "netzilla"

# In hostos.PACKAGES but deliberately not in the install steps, and why.
NOT_IN_THE_APT_LINE = {
    "net-tools": "arp, netstat and ifconfig: only where ip and ss are missing",
    "lsof": "macOS's way to name a connection's process; Linux uses ss",
    "nload": "never run: INT's LIVE RATES does its job",
    "iproute2": "ip and ss come with every Linux",
    "network-manager": "nmcli comes with every Mint and Ubuntu desktop, and "
                       "NetworkManager installed elsewhere takes over the network",
    "libcap2-bin": "getcap comes with every Ubuntu and Mint",
    "sudo": "comes with every Ubuntu and Mint",
}
# Not tools hostos knows about, but netzilla uses them: F4 and --window.
NOT_IN_THE_TABLE = {"xclip", "python3-tk"}


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _section(text: str, start: str, end: str) -> str:
    return text.split(start, 1)[1].split(end, 1)[0]


def _flat(text: str) -> str:
    return " ".join(text.split())


def _linux_steps() -> dict[str, str]:
    """The Linux install steps of each document."""
    return {
        "README.txt": _section(_read("README.txt"), "3a. LINUX (Ubuntu / Linux Mint)",
                               "3b. macOS"),
        "README.md": _section(_read("README.md"), "## Installing", "### What works where"),
        "INSTALL-FOR-FRIEND.txt": _section(_read("INSTALL-FOR-FRIEND.txt"),
                                           " LINUX (Ubuntu", " macOS (Ventura"),
    }


def _commands(text: str, start: str) -> list[str]:
    """Every command that starts with `start`, its continuation lines joined."""
    lines = text.splitlines()
    found = []
    for index, line in enumerate(lines):
        command = line.strip()
        if not command.startswith(start):
            continue
        while command.endswith("\\"):
            index += 1
            command = command[:-1].rstrip() + " " + lines[index].strip()
        found.append(command.split("#", 1)[0].strip())
    return found


def _tools_line(text: str) -> list[str]:
    """The packages of the apt command that installs the tools."""
    lines = [c for c in _commands(text, "sudo apt install") if "bind9-dnsutils" in c]
    assert len(lines) == 1, lines
    return [word for word in lines[0].split()[3:] if not word.startswith("-")]


def _expected_linux_packages() -> set[str]:
    in_table = {entry[0] for entry in hostos.PACKAGES.values() if entry[0]}
    assert set(NOT_IN_THE_APT_LINE) <= in_table, "a stale exception"
    return (in_table - set(NOT_IN_THE_APT_LINE)) | NOT_IN_THE_TABLE


def _render(renderable, width: int = 160) -> str:
    console = Console(width=width, record=True, color_system=None, file=io.StringIO())
    console.print(renderable)
    return console.export_text()


class _Pane:
    """What a pane needs from Textual, recording what it would show."""

    def __init__(self, fields=None):
        self._fields = fields or {}
        self.pushed: list[str] = []
        self.errors: list[tuple[str, str]] = []

    @property
    def palette(self):
        from netzilla.themes import get_palette

        return get_palette("phosphor-green")

    @property
    def services(self):
        return None

    def field(self, key):
        return self._fields.get(key, "")

    async def begin(self, message="…"):
        pass

    def progress(self, message):
        pass

    async def finish(self, message=""):
        pass

    async def push(self, renderable):
        self.pushed.append(_render(renderable))

    async def push_error(self, title, message):
        self.errors.append((title, str(message)))

    async def push_warning(self, title, message):
        pass


def _pane(cls, fields=None):
    class Pane(_Pane, cls):
        def __init__(self):
            cls.__init__(self)
            _Pane.__init__(self, fields)

    return Pane()


# ----------------------------------------------------------- version
def test_version_is_497():
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    assert __version__ == "4.9.7"
    project = tomllib.loads(_read("pyproject.toml"))
    assert project["project"]["version"] == __version__


def test_docs_name_497():
    readme_txt = _read("README.txt")
    assert " netzilla 4.9.7\n" in readme_txt
    assert " 4.9.7 — every program netzilla runs, in the install steps." in readme_txt
    assert readme_txt.count("tar -xzf netzilla-4.9.7.tar.gz") == 4
    assert "netzilla-4.9.6.tar.gz" not in readme_txt
    assert "(any 1.x, 2.x, 3.x or 4.x -> 4.9.7)" in readme_txt
    readme_md = _read("README.md")
    assert "Version 4.9.7." in readme_md and "**4.9.7**" in readme_md
    friend = _read("INSTALL-FOR-FRIEND.txt")
    assert "Installing netzilla 4.9.7" in friend
    assert friend.count("netzilla-4.9.7-friend.tar.gz") == 4
    assert "4.9.6" not in friend


def test_docs_test_counts_agree():
    readme_txt = _read("README.txt")
    readme_md = _read("README.md")
    this = _section(readme_txt, " 4.9.7 — ", " 4.9.6 — ")
    entry = re.search(r"\n     (\d+) tests \((\d+) new\)\.", this)
    assert entry, "4.9.7's entry gives its test count"
    total, new = entry.groups()
    assert int(new) == len(re.findall(r"^def test_", pathlib.Path(__file__).read_text(
        encoding="utf-8"), flags=re.M))
    assert f" {total} checks, about six minutes," in readme_txt
    assert f"\n{total} tests, all offline:" in readme_md
    assert "@@" not in readme_txt and "@@" not in readme_md


# ----------------------------------------------------- the Linux list
def test_every_install_doc_installs_every_linux_tool_netzilla_runs():
    expected = _expected_linux_packages()
    for name, steps in _linux_steps().items():
        packages = _tools_line(steps)
        assert len(packages) == len(set(packages)), (name, packages)
        assert set(packages) == expected, (name, set(packages) ^ expected)


def test_the_list_says_what_each_package_is_for():
    table = _section(_linux_steps()["README.txt"], " What each one is for:", " STEP 3 —")
    for package in _expected_linux_packages():
        assert re.search(rf"(^|\s){re.escape(package)}(,|\s)", table, flags=re.M), package
    details = _section(_read("README.md"), "<summary>What each package is for</summary>",
                       "</details>")
    for package in _expected_linux_packages() | {"git"}:
        assert f"`{package}`" in details, package
    # GitHub renders a table inside <details> only after a blank line.
    assert details.startswith("\n\n|")


def test_the_one_time_settings_follow_the_list():
    for name, steps in _linux_steps().items():
        flat = _flat(steps)
        assert "Should non-superusers be able to capture packets?" in flat, name
        assert "sudo usermod -aG wireshark $USER" in steps, name
        assert re.search(r"sudo systemctl enable --now vnstat", steps), name
        assert "bluetooth" in _flat(" ".join(_commands(steps, "sudo systemctl"))), name
        assert "log out and back in" in flat, name
    assert "sudo dpkg-reconfigure wireshark-common" in _linux_steps()["README.txt"]


def test_the_old_package_names_are_gone():
    for name, steps in _linux_steps().items():
        packages = _tools_line(steps)
        assert "dnsutils" not in packages and "arping" not in packages, name
    for path in [*SRC.rglob("*.py"), ROOT / "README.txt", ROOT / "README.md",
                 ROOT / "INSTALL-FOR-FRIEND.txt"]:
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"apt install[^\n]*(?<![\w-])dnsutils", text), path
        assert not re.search(r"apt install[^\n]*(?<![\w-])arping", text), path
    for path in SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"""["']dnsutils["']""", text), path
    readme_txt = _read("README.txt")
    assert "sudo apt install bind9-dnsutils" in readme_txt


def test_the_new_lines_fit_79_columns():
    step2 = _section(_read("README.txt"), " STEP 2 — Install the programs netzilla runs",
                     " STEP 3 — Install pipx")
    friend_linux = _linux_steps()["INSTALL-FOR-FRIEND.txt"]
    for line in (step2 + friend_linux).splitlines():
        assert len(line) <= 79, line


# ------------------------------------------------ macOS and Windows
def test_macos_steps_name_every_homebrew_tool():
    readme_txt = _section(_read("README.txt"), "3b. macOS", "3c. WINDOWS")
    readme_md = _section(_read("README.md"), "## Installing", "### What works where")
    friend = _section(_read("INSTALL-FOR-FRIEND.txt"), " macOS (Ventura", " WINDOWS (")
    formulas = {entry[1] for entry in hostos.PACKAGES.values()
                if entry[1] and not entry[1].startswith("--cask")} - {"nload"}
    assert formulas == {"mtr", "arping", "iftop", "vnstat", "bmon"}
    for name, steps in (("README.txt", readme_txt), ("README.md", readme_md),
                        ("INSTALL-FOR-FRIEND.txt", friend)):
        named = {word for command in _commands(steps, "brew install")
                 for word in command.split()[2:]}
        assert formulas | {"python", "pipx", "python-tk"} <= named, (name, named)
    for steps in (readme_txt, readme_md):
        assert "brew install --cask wireshark-app" in steps


def test_windows_steps_name_the_winget_ids():
    ids = {entry[2] for entry in hostos.PACKAGES.values() if entry[2]}
    assert ids == {"ShiningLight.OpenSSL.Light", "WiresharkFoundation.Wireshark"}
    readme_txt = _section(_read("README.txt"), "3c. WINDOWS", "3d. WHAT WORKS WHERE")
    readme_md = _section(_read("README.md"), "## Installing", "### What works where")
    for steps in (readme_txt, readme_md):
        for winget_id in ids:
            assert f"winget install {winget_id}" in steps, winget_id
    assert "winget install ShiningLight.OpenSSL.Light" in _read("INSTALL-FOR-FRIEND.txt")


# ------------------------------------------------------- the GitHub way
def test_readme_md_installs_from_github_the_way_it_unpacks():
    readme_md = _section(_read("README.md"), "## Installing", "### What works where")
    assert ("git clone https://github.com/BravoDeltaThr33/netzilla\ncd netzilla\n"
            "pipx install .") in readme_md
    # GitHub's Source code archive of tag vX.Y.Z unpacks to netzilla-X.Y.Z/.
    assert "tar -xzf netzilla-" not in readme_md
    assert "`netzilla-X.Y.Z/`" in readme_md
    readme_txt = _read("README.txt")
    assert "git clone https://github.com/BravoDeltaThr33/netzilla" in readme_txt
    assert _flat(readme_txt).count("netzilla-X.Y.Z/") >= 2


# ------------------------------------------------------------ licences
def test_ookla_comes_from_its_own_page_under_its_own_licence():
    readme_txt = _read("README.txt")
    docs = {
        "README.txt 3a": _section(readme_txt, "3a. LINUX (Ubuntu / Linux Mint)", "3b. macOS"),
        "README.txt 3b": _section(readme_txt, "3b. macOS", "3c. WINDOWS"),
        "README.txt 3c": _section(readme_txt, "3c. WINDOWS", "3d. WHAT WORKS WHERE"),
        "README.md": _section(_read("README.md"), "## Installing", "### What works where"),
        "INSTALL-FOR-FRIEND.txt": _read("INSTALL-FOR-FRIEND.txt"),
    }
    for name, text in docs.items():
        assert "https://www.speedtest.net/apps/cli" in text, name
        assert "personal, non-commercial" in _flat(text), name
    for text in (readme_txt, _read("README.md"), _read("INSTALL-FOR-FRIEND.txt")):
        assert "packagecloud" not in text and "script.deb.sh" not in text
        assert not re.search(r"speedtest[^\n]*\|\s*sudo", text)
    assert "ships none of" in _flat(docs["README.txt 3a"])
    assert "netzilla ships none of it" in _flat(docs["README.md"])


def test_npcap_licence_limit_is_in_the_windows_steps():
    readme_txt = _section(_read("README.txt"), "3c. WINDOWS", "3d. WHAT WORKS WHERE")
    for text in (readme_txt, _read("README.md"), _read("INSTALL-FOR-FRIEND.txt")):
        assert "Npcap's free licence covers up to five computers" in _flat(text)


def test_credits_name_the_clipboard_tools_f4_runs():
    from netzilla import clipboard

    names = " ".join(credit.name for credit in credits.all_credits())
    source = (SRC / "clipboard.py").read_text(encoding="utf-8")
    run = set(re.findall(r'shutil\.which\("([\w.-]+)"\)', source))
    assert run == {"wl-copy", "xclip", "xsel", "pbcopy", "clip.exe"}
    for tool in run:
        assert tool in names, tool
    assert callable(clipboard._tool_command)
    assert "nload" not in names, "netzilla never runs nload"


# ------------------------------------------------------ the app's hints
def test_install_hints_name_the_current_packages(monkeypatch):
    monkeypatch.setattr(hostos, "NAME", hostos.LINUX)
    assert hostos.install_hint("dig") == "sudo apt install bind9-dnsutils"
    assert hostos.install_hint("arping") == "sudo apt install iputils-arping"
    assert hostos.install_commands(["dig", "arping", "snmpget", "snmpbulkwalk"]) == [
        "sudo apt install bind9-dnsutils iputils-arping snmp"]
    monkeypatch.setattr(hostos, "NAME", hostos.MACOS)
    assert hostos.install_hint("arping") == "brew install arping"
    assert hostos.install_hint("dig") == "dig is built into macOS."
    monkeypatch.setattr(hostos, "NAME", hostos.WINDOWS)
    assert hostos.install_hint("arping") == (
        "arping is not available on Windows — the LAN tab falls back to ping "
        "and the ARP table.")


def test_help_card_names_bind9_dnsutils():
    from netzilla.help import get_help

    assert "sudo apt install bind9-dnsutils" in get_help("DNSWhoisPane", "records", "linux").note
    assert "dnsutils" not in get_help("DNSWhoisPane", "records", "macos").note


def test_diag_tool_check_installs_with_the_table(monkeypatch):
    from netzilla.local import netdiag
    from netzilla.screens.diagnostics import DiagnosticsPane

    monkeypatch.setattr(hostos, "NAME", hostos.LINUX)
    tools = ["ping", "traceroute", "tracepath", "mtr", "dig", "whois", "openssl"]
    monkeypatch.setattr(netdiag, "tools_status", lambda: [(t, False) for t in tools])
    pane = _pane(DiagnosticsPane)
    asyncio.run(pane._tools())
    text = _flat(" ".join(pane.pushed))
    assert ("sudo apt install bind9-dnsutils iputils-ping iputils-tracepath mtr-tiny "
            "openssl traceroute whois") in text
    assert all(text.count(t) for t in tools)


def test_diag_and_dns_say_how_to_get_a_missing_tool(monkeypatch):
    from netzilla.screens.diagnostics import DiagnosticsPane
    from netzilla.screens.dns_whois import DNSWhoisPane

    expected = {
        hostos.LINUX: ("Install it with:\n    sudo apt install mtr-tiny",
                       "Install it with:\n    sudo apt install bind9-dnsutils"),
        hostos.MACOS: ("Install it with:\n    brew install mtr",
                       "dig normally comes with macOS"),
        hostos.WINDOWS: ("mtr is not available on Windows — netzilla runs Windows' own "
                         "pathping instead.",
                         "dig is not available on Windows — ALL RECORDS and REVERSE ask "
                         "Cloudflare"),
    }
    for system, (mtr_text, dig_text) in expected.items():
        monkeypatch.setattr(hostos, "NAME", system)
        diag = _pane(DiagnosticsPane)
        asyncio.run(diag._missing("mtr"))
        assert diag.errors == [("mtr not installed", mtr_text)], system
        dns = _pane(DNSWhoisPane)
        asyncio.run(dns._missing("dig"))
        (title, message), = dns.errors
        assert title == "dig not installed" and dig_text in message, (system, message)


def test_dup_ip_watch_says_how_to_add_arping(monkeypatch):
    from netzilla.local import arpwatch
    from netzilla.screens.lan import LANPane

    def watch_with(method):
        async def watch(ip, seconds=8.0, interval=1.0):
            return {"ip": ip, "method": method, "rounds": 1, "macs": [],
                    "conflict": False}
        return watch

    fields = {"target": "192.168.1.1", "secs": "2", "every": "1"}
    cases = [
        (hostos.LINUX, "neighbour cache",
         "neighbour cache · sudo apt install iputils-arping adds active ARP checks"),
        (hostos.MACOS, "neighbour cache",
         "neighbour cache · brew install arping adds active ARP checks"),
        (hostos.WINDOWS, "neighbour cache", "neighbour cache"),
        (hostos.LINUX, "arping + neighbour cache", "arping + neighbour cache"),
    ]
    for system, method, shown in cases:
        monkeypatch.setattr(hostos, "NAME", system)
        monkeypatch.setattr(arpwatch, "watch", watch_with(method))
        pane = _pane(LANPane, fields)
        asyncio.run(pane._dupip())
        text = _flat(" ".join(pane.pushed).replace("│", " "))
        assert _flat(f"METHOD {shown}") in text, (system, method, text)
        if shown == method:
            assert "adds active ARP checks" not in text, (system, method)
