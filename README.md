# netzilla

A single-window, retro-CRT-styled terminal app that pulls together the free
network, DNS, TLS, routing, threat-intel and hardware-lifecycle lookups a
network admin actually reaches for, plus the local tools (`dig`, `whois`,
`openssl`, `ping`, `traceroute`, `mtr`) that no API should be replacing.

Twenty-one tabs, seventeen dark colour themes, **free and open data sources
only**, and zero setup to start using most of it. Runs on **Linux, macOS and
Windows**, in a terminal or in a window of its own (`netzilla.exe` on
Windows), with pixel graphs wherever the terminal can draw them and clean
text everywhere else. **Version 4.9.7.**

![LIVE AIR in kitty — every Wi-Fi network graphed live](docs/showcase/live-air.gif)

[README.txt](README.txt) is the full manual: every install step, option and
troubleshooting tip, and what changed in each release.

## What's new in 4.9

**4.9.7** puts every program netzilla runs into the install steps: one apt
command for Ubuntu and Mint, with [what each package is for](#installing),
and the macOS and Windows extras. dig's package is now `bind9-dnsutils` and
arping's `iputils-arping`, which works without root, in the app's own hints
too. README.md installs with `git clone`, Ookla's Speedtest CLI comes from
Ookla's own page under its own licence, and the Windows steps say that
Npcap's free licence covers up to five computers.

**4.9.6** adds **work mode**: one switch on SETTINGS (under BEHAVIOUR, or
<kbd>Ctrl</kbd>+<kbd>P</kbd> "Work mode", or `netzilla --work-mode` for one
run) turns off the free services whose terms are for personal or
non-commercial use only — IP-API, VirusTotal, AbuseIPDB, abuse.ch's URLhaus,
ThreatFox and MalwareBazaar, Shodan InternetDB, RIPEstat, MAC Vendors,
Qualys SSL Labs and Ookla's Speedtest. netzilla then doesn't ask them,
doesn't answer from what it cached from them, and says "off in work mode"
where their answers would have been; the header says WORK MODE. BGP/ASN,
HOST PROFILE and FLOW use Team Cymru over DNS instead of RIPEstat and IP-API.
SUBMIT URL TO VT now asks before anything is sent, and repeats the warning.
[Adding URLhaus](#adding-urlhaus-to-netzilla) is explained step by step,
here, in README.txt §4 and on THREAT → URLHAUS SNAPSHOT. And DASH has a new
skyline beside its title, replacing Tokyo.

**4.9.5** adds a credits list: the data netzilla ships, the online services
it asks, the libraries it is built on and the tools it runs, each with its
licence or terms. SETTINGS → CREDITS shows it (or <kbd>Ctrl</kbd>+<kbd>P</kbd>
"Credits"), `netzilla --credits` prints it, and it is at the end of this
page. IP LOOKUP credits DB-IP for the network data in IPLogs' answers, as
DB-IP's CC BY 4.0 licence asks, and NTP DRIFT asks Cloudflare's time service
by default, because the NTP Pool asks software not to use pool.ntp.org by
default.

**4.9.4** keeps netzilla within the licences and terms of everything it
uses. It no longer ships a copy of the URLhaus database, because abuse.ch's
terms don't allow passing it on: `netzilla --update-urlhaus` downloads your
own with your free abuse.ch Auth-Key, through abuse.ch's new keyed export.
SSL LABS GRADE shows Qualys' terms and SSL Labs' own messages before it asks
for an assessment, and says the hostname goes to Qualys. OOKLA TEST no
longer accepts Ookla's licence for you. THREAT, DISCOVERY, CREDS and
LIFECYCLE credit the NVD, Have I Been Pwned and EOSL.ai as each asks.
`netzilla --licenses` prints the notices for the data netzilla ships and the
services it asks, and netzilla.exe carries the licences of Python and every
library inside it, also beside it on each release as
`THIRD-PARTY-NOTICES.txt`.

**4.9.3** puts DASH's panels in a new order: NETWORK and its live NETWORK
PULSE graphs (now two rows taller) share the top row, THIS MACHINE, TERMINAL
and LOCAL TOOLING fill the middle, and API QUOTA, API KEYS and DATA & CACHE
sit at the bottom. It still fits a 160 × 50 terminal wherever 4.9.2 did,
before and after REFRESH.

**4.9.2** checks every button against what it does and what its card says,
and fixes what didn't match: QUICK CHECK and OPENSSL HANDSHAKE take an IP
address (and OPENSSL HANDSHAKE uses Python's own TLS when openssl isn't
installed); RESOLVER CHECK no longer warns of hijacking when no resolver
answered; RIPE WHOIS takes a prefix, works for unrouted space and shows
route objects; SYSLOG CATCH no longer holds its port after a typo; SEARCH
FAMILIES matches every word (its own example, `catalyst 3850`, found
nothing); CONFIG no longer lists "protocol" as an err-disabled port; the
SETTINGS drop-downs follow T and Ctrl+P, so SAVE keeps the theme on screen;
Enter in a SETTINGS box saves; TEST KEYS checks the NVD key; and several
help cards now say what their buttons really do.

**4.9.1** asks for versions with no known security holes: Pillow 13.0+ on
Python 3.11 and later (12.3, the newest it can run, on Python 3.10),
setuptools 84.1+ to build and pytest 9.0.3+ for the tests. Upgrade with
`pipx install --force .` to bring in the newer Pillow.

**4.9.0:** The best picture each terminal can draw. kitty and Ghostty set
the standard, and netzilla now gets as close to it as every other terminal allows: at
start-up it asks the terminal which images it draws, its colours, its cell
size and whether it draws sextants itself, and takes the best of each.
`netzilla --terminal` and DASH's TERMINAL panel say what it chose.

- **Pixel graphs in more terminals:** Konsole 22.04+ and kitty older than
  0.28 (kitty images placed directly), iTerm2, WezTerm and mlterm (iTerm2
  inline images), foot and `xterm -ti vt340` (Sixel, sent in pieces to stay
  under xterm's 1000-pixel limit).
- **Cleaner text elsewhere:** quadrants where sextants would come from the
  font (xterm, rxvt-unicode, st, mlterm, iTerm2, Terminal.app, PuTTY), half
  blocks and 16 colours on the Linux console, 24-bit colour found by asking
  when `$COLORTERM` doesn't say (256 where that's all there is), and more
  terminals recognised by name.
- **Your choice wins:** SETTINGS → DISPLAY gains IMAGES, COLOURS and GLYPHS
  (also in the command palette); `--images`, `--colours` and `--glyphs` set
  them for one run.
- **Fixed:** <kbd>F1</kbd>–<kbd>F12</kbd> leave a tab whose button has the
  focus; DASH fits 160 × 50 in Tilix again; a terminal that has only just
  opened gets a second to answer, so its graphs no longer drop to text;
  SETTINGS opened first no longer calls pixel graphs text; mlterm's bold text
  is no longer on white.

![DASH's banner in kitty (the Ghostty look), Konsole, mlterm, xterm, Tilix and rxvt-unicode](docs/showcase/24-terminals.png)

## What's in it

| Tab | What it does |
|---|---|
| **DASH** | The network (public IP, DNS, Wi-Fi) beside a live NETWORK PULSE graph; this machine, the terminal and how graphs are drawn, local tools; API quota, key sources and data — three rows on one 160 × 50 screen |
| **IP LOOKUP** | One address, five independent reputation/geo opinions in parallel |
| **SUBNET** | IPv4/IPv6 CIDR maths, splitting, host fitting, range → CIDR |
| **DNS/WHOIS** | `dig`/`whois`, RDAP, DoH resolver-disagreement check, typosquat scan; DNS-over-HTTPS and a built-in DIG +TRACE when `dig` is missing |
| **SSL/TLS** | Local cert check, SSL Labs grade, crt.sh Certificate Transparency search |
| **BGP/ASN** | Prefix origin, AS overview, peers, RPKI, origin history (hijack alerts) |
| **THREAT** | CVE with CVSS, EPSS and KEV; URLhaus, ThreatFox/MalwareBazaar/Feodo, first-seen timeline |
| **DISCOVERY** | What the internet sees on an address: InternetDB scan; HOST PROFILE (ports and CVEs, organisation and location, origin AS, registry and abuse contact, from four free sources at once); CVE DETAIL, ranked by already exploited (CISA KEV), likely to be (FIRST EPSS), then severity (NVD CVSS) |
| **LAN** | Sweep that names every device on the network, per-device IDENTIFY, rogue-DHCP detector, duplicate-IP watch, SNMP, syslog catcher |
| **INT** | Per-interface live throughput graphs, iftop/vnstat/bmon reports, NIC maker |
| **WIFI** | A Wi-Fi workbench, plus BLUETOOTH and BT TRACKERS ([below](#the-wifi-tab)) |
| **CAPTURE** | Live or bounded tshark/tcpdump capture, protocol stats, pcap save/read |
| **FLOW** | This host's own connections: top talkers with ASN/geo/reverse DNS (LAN peers identified), service breakdown, bandwidth, blacklist flagging |
| **MAC** | Offline IEEE vendor lookup (~54,000 prefixes), private-MAC detection, "is it on my LAN right now?" |
| **LIFECYCLE** | Hardware end-of-sale/end-of-life dates; SOFTWARE EOL: is `ubuntu 20.04` or `panos 10.2` still supported? (close to 500 products from endoflife.date) |
| **STATUS** | Live status for 180 cloud/SaaS vendors: "is it us or them?" |
| **SPEED** | Built-in speed test (four streams to Cloudflare's free endpoints): download, upload, latency, jitter, bufferbloat graded A+ to F, drawn live, data use capped |
| **DIAG** | ping, traceroute+ASN, mtr, port list, path MTU, NTP drift |
| **CONFIG** | Paste in a `show interfaces`/running-config and get it summarized, fully local |
| **CREDS** | Pwned-password (k-anonymity) and breach-directory lookup |
| **SETTINGS** | Every API key, theme, graphics mode, images, colours and glyphs, notifications, cache controls, work mode |

Most of it needs no API key and no root. Every live view has a **REFRESH
EVERY (s)** box: blank for its default (3 s for LIVE AIR and SIGNAL, 1 s for
most others) or any number, such as `0.5` or `10`. Links are clickable, and a
long run that finishes while the terminal is in the background sends a
desktop notification.

![DASH in kitty](docs/showcase/01-dash-pixel.png)

DASH's title sits between two pictures recoloured from the theme: a horned
beast whose breath rolls through the theme's colours, and a city skyline at
night (the CCTV tower, the Bird's Nest and the Water Cube).
They are pixels in kitty and Ghostty and sextants elsewhere; narrow windows
show the title alone.

![The breath, looping](docs/showcase/dash-fire.gif)

| DISCOVERY → HOST PROFILE | DISCOVERY → CVE DETAIL |
|---|---|
| ![HOST PROFILE](docs/showcase/12-discovery-host-profile.png) | ![CVE DETAIL with EPSS and KEV](docs/showcase/11-discovery-cve-detail.png) |

## Installing

**Windows, the quick way:** download
[netzilla.exe](https://github.com/BravoDeltaThr33/netzilla/releases/latest/download/netzilla.exe)
from the [latest release](https://github.com/BravoDeltaThr33/netzilla/releases/latest)
and double-click it: no Python and nothing else to install.

Otherwise netzilla needs **Python 3.10+** and [pipx](https://pipx.pypa.io/),
and it runs the standard network tools of your system. On Ubuntu and Linux
Mint this installs every one it uses:

```bash
# Ubuntu 22.04 / 24.04, Linux Mint 21 / 22
sudo apt update
sudo apt install -y python3 python3-venv pipx git
sudo apt install bind9-dnsutils whois openssl iputils-ping iputils-tracepath \
    traceroute mtr-tiny iputils-arping snmp iw bluez rfkill tshark tcpdump \
    iftop vnstat bmon xclip python3-tk
# tshark asks "Should non-superusers be able to capture packets?": answer Yes
sudo usermod -aG wireshark $USER       # capture without sudo (log out and back in)
sudo systemctl enable --now vnstat bluetooth
pipx ensurepath                        # then open a new terminal
```

<details>
<summary>What each package is for</summary>

| Package | What uses it |
|---|---|
| `bind9-dnsutils` | `dig`: DNS/WHOIS asks the DNS server you name (without it, Cloudflare over HTTPS answers), and the Team Cymru AS lookups on DIAG → TRACEROUTE +ASN (and BGP/ASN, DISCOVERY and FLOW in work mode) |
| `whois` | DNS/WHOIS → WHOIS (without it, netzilla asks the WHOIS servers itself) |
| `openssl` | SSL/TLS → OPENSSL HANDSHAKE's full report |
| `iputils-ping` | DIAG → PING and PATH MTU, LAN → SWEEP, WIFI → DEVICES |
| `traceroute`, `iputils-tracepath` | DIAG → TRACEROUTE +ASN (tracepath when there is no traceroute) |
| `mtr-tiny` | DIAG → MTR REPORT |
| `iputils-arping` | LAN → DUP-IP WATCH's active ARP checks, with no root (it takes the place of the package called `arping`, which needs root) |
| `snmp` | LAN → SNMP POLL |
| `iw` | WIFI: exact dBm, LINK HEALTH and DEEP SCAN (a scan needs root, or the one-time fix WIFI → TOOL CHECK shows) |
| `bluez`, `rfkill` | WIFI → BLUETOOTH and BT TRACKERS |
| `tshark`, `tcpdump` | CAPTURE and WIFI → PACKETS |
| `iftop`, `vnstat`, `bmon` | INT → IFTOP SNAPSHOT, VNSTAT REPORT and BMON SNAPSHOT (iftop needs root, or the one-time `setcap` INT shows) |
| `xclip` | F4 copies a tab's results to the clipboard with it; Tilix and other VTE terminals have no other way (`wl-clipboard` on a Wayland desktop) |
| `python3-tk` | `netzilla --window` |
| `git` | the `git clone` below |

Every Mint and Ubuntu desktop already has the rest: NetworkManager (`nmcli`,
for WIFI → SCAN and LIVE AIR), iproute2 (`ip` and `ss`), libcap2-bin and
pkexec. A missing tool stops only the action that needs it, and the tab names
the package that brings it back (README.txt §3a has the same list).

</details>

```bash
# macOS (dig, whois, openssl, tcpdump and the SNMP tools come with it)
brew install python pipx mtr
brew install arping iftop vnstat bmon python-tk   # DUP-IP WATCH, INT's tools, --window
pipx ensurepath        # then open a new terminal
```

```powershell
# Windows 10 / 11, in Windows Terminal (the network tools are Windows' own)
winget install Python.Python.3.13
winget install Git.Git
winget install ShiningLight.OpenSSL.Light   # optional: OPENSSL HANDSHAKE's full report
py -m pip install --user pipx
py -m pipx ensurepath  # then open a new terminal
```

Then, on any of them:

```bash
git clone https://github.com/BravoDeltaThr33/netzilla
cd netzilla
pipx install .         # upgrading: git pull, then pipx install --force . (settings are kept)
netzilla               # opens on DASH
```

A release's *Source code* archive works as well: it unpacks to
`netzilla-X.Y.Z/`, so `cd` into that before `pipx install .`.

Pillow (for the pixel graphs) comes with it, and the speed test is built in.
SPEED's optional OOKLA TEST needs Ookla's own
[Speedtest CLI](https://www.speedtest.net/apps/cli), from Ookla's page (its
licence is for personal, non-commercial use, and you accept it yourself on
its first run; netzilla ships none of it and leaves it off in work mode), or
the unofficial client: `pipx inject netzilla speedtest-cli`. A tab missing a
tool it wraps names the command (`apt`, `brew` or `winget`) that installs it;
see `DIAG → TOOL CHECK` and `WIFI → TOOL CHECK`. README.txt §3 has every step
for each system.

Packet capture on CAPTURE and WIFI → PACKETS:

```bash
# Linux: tshark and tcpdump are in the apt line above
# macOS: Wireshark brings ChmodBPF, so capturing needs no sudo (log out and back in)
brew install --cask wireshark-app
# Windows: Wireshark, plus the Npcap driver from https://npcap.com (winget's install leaves it out)
winget install WiresharkFoundation.Wireshark
```

Npcap's free licence covers up to five computers; more than that needs
[Npcap OEM](https://npcap.com/oem/). Only capture, scan or sweep networks you
own or are allowed to test.

On Windows, run netzilla in Windows Terminal (1.22 or later draws the pixel
graphs: `winget upgrade Microsoft.WindowsTerminal`), and on Windows 11 24H2 or
later allow desktop apps your location (Settings → Privacy & security →
Location), or Windows hides the Wi-Fi networks from WIFI → SCAN.

### What works where

Every lookup over the internet works the same on all three. The local tools
differ:

| | macOS | Windows |
|---|---|---|
| **DNS/WHOIS** | Everything, with the `dig` and `whois` macOS ships | ALL RECORDS and REVERSE over DNS-over-HTTPS (no `dig`), so the DNS-server box is ignored; DIG +TRACE walks the delegation itself; built-in WHOIS client |
| **SSL/TLS** | LibreSSL's full handshake report | Python's own TLS handshake unless you install OpenSSL |
| **LAN** | ROGUE DHCP needs sudo; SNMP tools built in | ROGUE DHCP needs Windows Terminal opened with *Run as administrator* (offers heard on a raw socket); no SNMP POLL (no current Net-SNMP for Windows) |
| **INT** | LIVE RATES built in; iftop/vnstat/bmon from Homebrew | LIVE RATES; no iftop/vnstat/bmon |
| **WIFI** | No BSSIDs or AP makers on 14.4+; a scan takes a few seconds; no retries or missed beacons | Everything but retries and missed beacons |
| **CAPTURE** | Wireshark with ChmodBPF, or a sudo session | Wireshark with Npcap; no tcpdump |
| **FLOW** | Process names for your own programs without sudo | Everything |
| **DIAG** | `mtr` needs root (AUTHENTICATE or sudo) | `tracert` and `pathping` |
| **Pixel graphs** | kitty, Ghostty, iTerm2 and WezTerm | Windows Terminal 1.22+ and WezTerm (Sixel); text graphs in older Windows Terminals |

## Pixels where the terminal can draw them, text everywhere else

netzilla asks the terminal what it is before the interface starts (most
answer within a few hundredths of a second) and draws its graphs and DASH's
banner in the best form the terminal has. A picture sits exactly where the
text graph would, with labels, axes and channel numbers kept as text, so
nothing moves when you switch.

| Terminal | How the pictures get there |
|---|---|
| kitty 0.28+, Ghostty 1.0+ (in tmux too, with `set -g allow-passthrough on` in `~/.tmux.conf` and 24-bit colour on) | kitty images with Unicode placeholders: the pictures move with the text |
| Konsole 22.04+, kitty older than 0.28 | kitty images placed directly, beneath the text |
| iTerm2, [WezTerm](https://wezterm.org/), mlterm | iTerm2 inline images |
| Windows Terminal 1.22+, WezTerm on Windows, foot, xterm in VT340 mode | Sixel |
| Tilix, GNOME Terminal, Alacritty, rxvt-unicode, st, the Linux console… | text graphs, in sextants, quadrants or half blocks, whichever the terminal draws cleanly |

| kitty / Ghostty | any other terminal |
|---|---|
| ![LIVE AIR, pixel graphs](docs/showcase/02-wifi-live-air-pixel.png) | ![LIVE AIR, text graphs](docs/showcase/03-wifi-live-air-text.png) |

Choose **Auto** (default), **Pixel** or **Text** on SETTINGS → DISPLAY, and
beside it the kind of image, the colours and the block characters, or set
them for one run: `netzilla --graphics text`, `--images sixel`, `--colours
256`, `--glyphs quadrant`. `netzilla --terminal` lists everything it found
and why. For pixels at their best, use [kitty](https://sw.kovidgoyal.net/kitty/)
0.28+ or [Ghostty](https://ghostty.org/) 1.0+ (README.txt §3 has the commands
for both).

## Its own window, and netzilla.exe

`netzilla.exe` on Windows, and `netzilla --window` (or `netzilla-window`)
anywhere Python has tkinter (`sudo apt install python3-tk` on Ubuntu and
Mint), open netzilla in a window drawn the way Ghostty draws it: JetBrains Mono at
Ghostty's cell size, 24-bit colour, box drawing, blocks, sextants and braille
drawn to the pixel, and pictures for the graphs and DASH's banner, under a CRT
glow and scanlines (*Ctrl+P → Window: CRT glow and scanlines* turns them off).
It opens at DASH's 160 × 50 with the text as large as fits the screen (up to
13 pt), and resizing gives netzilla more or fewer cells, as a terminal would.

Keys and the mouse work as in a terminal, plus **Ctrl +/−** text size
(remembered), **Ctrl 0** the size that fits DASH, **F11** or **Alt+Enter** full
screen, **Ctrl+V** paste and **Ctrl+click** to open a link. F4 copies straight
to the clipboard, and a long run that ends while the window is behind others
says so in the title bar and flashes the taskbar button.

GitHub builds netzilla.exe on Windows from every change, starts it once to
check that it draws DASH and answers keys, and keeps it with the run
(**Actions → netzilla.exe → the newest run → Artifacts**); a version tag such
as `v4.9.0` attaches it to that release. To build it yourself on Windows:
`py -m pip install . pyinstaller`, then `py packaging\build_exe.py`. On its
first start SmartScreen may step in: *More info → Run anyway*.

![netzilla.exe's window: DASH at 160 × 50, with the CRT glow and scanlines](docs/showcase/23-window-dash.png)

## The WIFI tab

Press a button once and its live view keeps updating in place until you press
another (or for as many seconds as **STOP AFTER** says).

| Button | What you get |
|---|---|
| **LIVE AIR** | Every network with a live signal bar and its last ten dBm readings, a big graph of yours (or the one you click), a live channel spectrum, vanished networks marked *gone*, and the 2.4 GHz 1/6/11 load; every 3 s, or as REFRESH EVERY says (1 s works) |
| **SIGNAL** | One network's dBm as a full-height live graph: walk the building and watch it |
| **LINK HEALTH** | Your own connection, live: signal and bitrate graphs, retransmissions per second, missed beacons, roaming, addresses/gateway/DNS, and a plain-English verdict |
| **DEVICES** · **PORTS** | Who else is on this Wi-Fi (the LAN sweep, on its subnet), and their identifying ports, with a "worth a second look" list (Telnet on a smart plug, RDP left on…) |
| **TRAFFIC** · **PACKETS** | The wireless interface's download/upload second by second and which apps talk to whom over it; a live capture with packets/sec, protocols, the busiest hosts (named from the DNS lookups seen) and the lookups themselves |
| **CHANNELS** | Every network as a hump across the channels it really occupies (20/40/80/160 MHz, from the driver), and the channel to pick |
| **BLUETOOTH** | Every device broadcasting nearby: name, maker, best guess at what it is (phone, earbuds, watch, tracker…), signal history, rough distance, first and last heard. It only listens: it never pairs or connects |
| **BT TRACKERS** | Trackers near you for 10+ minutes, or heard on two networks you were on (remembered locally for seven days), flagged with what to do about one that isn't yours; never an AirTag with its owner |
| **EXPORT CSV** · **SCAN** · **DEEP SCAN** | All of the above as CSV; the one-shot survey; exact dBm via `iw` |

Click a row in LIVE AIR, BLUETOOTH or BT TRACKERS to graph it, and again to
show only it with everything known about it (from the keyboard:
<kbd>Tab</kbd> to the list, <kbd>↑</kbd> <kbd>↓</kbd> to pick,
<kbd>Enter</kbd>, <kbd>Esc</kbd> to step back). The pick carries over: BT
TRACKERS keeps the device picked in BLUETOOTH, and SIGNAL watches the network
picked in LIVE AIR when the GRAPH box is empty. LIVE AIR never waits for the
radio: it shows the latest finished scan while new ones (2–4 seconds on most
adapters) run in the background, reads your own network from the driver every
update, and says how old the newest reading is.

| WIFI → BLUETOOTH | WIFI → LINK HEALTH |
|---|---|
| ![BLUETOOTH on the WIFI tab](docs/showcase/18-wifi-bluetooth-pixel.png) | ![LINK HEALTH](docs/showcase/06-wifi-link-health-pixel.png) |

More in [`docs/showcase/`](docs/showcase/). The Wi-Fi, LAN and speed-test
screenshots use invented sample data; the rest are live lookups of public
hosts (scanme.nmap.org, nmap.org), across a range of themes.

## Who's on my network?

Leave the box empty on **LAN → SWEEP** (or press **WIFI → DEVICES**) and
netzilla sweeps the subnet you're on and names every device it finds:

```
IP            MAC                VENDOR       HOSTNAME             DEVICE                DETAILS
192.168.1.1   08:9b:f1:3c:52:9f  eero         —                    Router / gateway      TTL 64 · Unix-like
192.168.1.12  04:0e:3c:8a:21:5d  HP           HP-OfficeJet-8020    Printer               HP OfficeJet Pro 8020 · IPP print
192.168.1.44  5a:e1:07:9d:40:2c  private MAC  Alexs-iPhone         iPhone                iPhone15,2 · Apple Continuity
```

*(illustrative)* The vendor comes from the full IEEE registry, bundled and
offline; the name from whatever the device answers (your router's DNS, mDNS,
NetBIOS or UPnP). **DEVICE** is netzilla's best guess from all of it, and
**IDENTIFY** on one IP shows the evidence and which tell-tale ports are open.
No API, no key. With a VPN up, the probes stay on your own LAN, never across
the tunnel, and home-address lookups never go to the VPN's DNS.

## Themes and colours

Seventeen dark retro palettes: `phosphor-green` (default), `amber-phosphor`,
`ice-cyan`, `vhs-magenta`, `ember-rust`, `sapphire-ice`, `sunset-mesa`,
`desert-sage`, `miami-night`, `arcade-pop`, `neon-mint`, `vapor-pop`,
`crt-neon`, `cyber-coral`, `route-66`, `space-1975`, `disco-70s`. Press
<kbd>T</kbd> to cycle, or pick one on SETTINGS; the pixel graphs follow the
theme. For scanlines, phosphor glow and screen curvature, run netzilla inside
[cool-retro-term](https://github.com/Swordfish90/cool-retro-term) (text
graphs).

In every theme, values are coloured by what they are, the same way on every
tab and in the pixel graphs: signal, quality, latency, errors and scores
(CVSS, EPSS, SSL grades, bufferbloat…) on one scale, excellent **green** ·
good **blue** · fair **yellow** · weak **orange** · very weak **red**; states
from ESTAB/OK/up green to PROBLEM/down red; and bands, channels, SSIDs,
security levels, IPs (teal), MACs (lilac), vendors, hostnames and device
types each in a colour of their own.

## Keys and commands

| Key | Does |
|---|---|
| <kbd>←</kbd> <kbd>→</kbd> | Switch tabs (with the tab bar focused) |
| <kbd>Tab</kbd> / <kbd>Shift</kbd>+<kbd>Tab</kbd> | Move between fields and buttons |
| <kbd>Enter</kbd> | In a box: run that box's action. On a button: press it |
| <kbd>T</kbd> | Next colour theme (<kbd>Ctrl</kbd>+<kbd>T</kbd> while typing in a box) |
| <kbd>F1</kbd> / <kbd>F2</kbd> | DASH / SETTINGS |
| <kbd>F3</kbd> | Roll this tab's controls up / down (or ▲ ▼) |
| <kbd>F4</kbd> | Copy this tab's results as text (clipboard, OSC 52 over SSH, or a file) |
| <kbd>Ctrl</kbd>+<kbd>P</kbd> | Command palette: any tab, theme, graphics mode, copy, clear cache, credits, work mode |
| <kbd>Ctrl</kbd>+<kbd>R</kbd> | Clear the response cache |
| <kbd>↑</kbd> <kbd>↓</kbd> <kbd>Enter</kbd> <kbd>Esc</kbd> | In a live list (LIVE AIR, BLUETOOTH, BT TRACKERS): pick a row, show only it, step back |
| <kbd>Q</kbd> | Quit (<kbd>Ctrl</kbd>+<kbd>Q</kbd> anywhere) |

Letters work in either case. `netzilla --tab wifi` opens on a tab (any case,
or a unique start of its name); `netzilla --help` lists the one-shot commands
(`ip`, `dns`, `asn`, `software`, `sweep`, …) for scripting, with `--json`.

## API keys and data sources

Most tabs work with nothing configured, and **netzilla ships with no API
keys**, so any copy is safe to keep and pass along. A handful of reputation
lookups need a key from a **free** account:
[AbuseIPDB](https://www.abuseipdb.com/account/api),
[VirusTotal](https://www.virustotal.com/gui/my-apikey),
[GreyNoise](https://viz.greynoise.io/signup) and
[abuse.ch](https://auth.abuse.ch/); [NVD](https://nvd.nist.gov/developers/request-an-api-key)'s
free key is optional and raises its rate limit. Nothing in netzilla needs a
paid plan. Type keys on the **SETTINGS** tab (<kbd>F2</kbd>), SAVE SETTINGS,
then TEST KEYS; they are stored only in `~/.config/netzilla/config.toml` (mode
0600), or `%APPDATA%\netzilla\config.toml` on Windows.

All sources are free: IP-API, AbuseIPDB, VirusTotal (public API), GreyNoise
Community, IPLogs, RDAP, Cloudflare/Google/Quad9 DNS-over-HTTPS, Qualys SSL
Labs, crt.sh, RIPEstat, Team Cymru, NVD, CISA KEV, FIRST EPSS, abuse.ch
(URLhaus, ThreatFox, MalwareBazaar, Feodo Tracker), Shodan InternetDB,
macvendors.com, EOSL.ai, endoflife.date, OutageDeck, Cloudflare's speed-test
endpoints and Have I Been Pwned, plus the local tools. README.txt §6 lists
each one's limits. Responses are cached in SQLite, so repeat lookups cost no
quota. Several free tiers (IP-API, AbuseIPDB's free plans, VirusTotal's
public API, Shodan InternetDB, abuse.ch, RIPEstat, MAC Vendors, Qualys SSL
Labs, Ookla) are for personal or non-commercial use only, so read their
terms before using netzilla for work.

### Work mode

For netzilla at work, switch on **work mode**: SETTINGS (<kbd>F2</kbd>) →
BEHAVIOUR, <kbd>Ctrl</kbd>+<kbd>P</kbd> "Work mode", or `netzilla
--work-mode` for one run. It turns off IP-API, VirusTotal, AbuseIPDB,
abuse.ch's URLhaus, ThreatFox and MalwareBazaar (your URLhaus snapshot too),
Shodan InternetDB, RIPEstat, MAC Vendors, Qualys SSL Labs and Ookla:
netzilla doesn't ask them, doesn't answer from what it cached from them, and
says "off in work mode" where their answers would have been. Feodo Tracker
and SSLBL stay on (abuse.ch makes them CC0, commercial use included), and so
does GreyNoise Community, whose free account allows internal business use.
Work mode follows the terms as they read in December 2026; it is a
convenience, not legal advice, and the other services keep their own terms.

### Adding URLhaus to netzilla

netzilla ships no URLhaus data: abuse.ch's terms let you download it with
your own free Auth-Key, but not pass it on. To add it:

1. Sign in at [auth.abuse.ch](https://auth.abuse.ch/) (with Google, GitHub,
   X, LinkedIn or a link sent by email) and take the **Auth-Key** from your
   profile there.
2. Press <kbd>F2</kbd>, paste it into "abuse.ch Auth-Key (URLhaus)", press
   SAVE SETTINGS, then TEST KEYS (or set `NETZILLA_ABUSECH_AUTH_KEY`).
   THREAT's URLHAUS CHECK, IOC LOOKUP and FIRST-SEEN TIMELINE now ask
   URLhaus, ThreatFox and MalwareBazaar live, and so does `netzilla urlhaus`.
3. For the offline copy, which answers when the live API can't (and with
   `--offline`), run `netzilla --update-urlhaus`. It downloads the URLs added
   to URLhaus in the last 30 days to `~/.config/netzilla/urlhaus.csv.gz`
   (`%APPDATA%\netzilla` on Windows); abuse.ch asks for one download every 5
   minutes at most.
4. Or sign in at [urlhaus.abuse.ch/api](https://urlhaus.abuse.ch/api/),
   download a dump yourself (CSV or JSON; the full one covers 90 days) and
   load it with `netzilla --import-urlhaus FILE` (.csv, .json, .zip or the
   plain-text URL list).
5. THREAT → URLHAUS SNAPSHOT and DASH show its date and size. Run step 3
   again whenever you want it fresher.

The snapshot is for your own not-for-profit use under
[abuse.ch's terms](https://abuse.ch/terms-of-use/): keep it to yourself.

SSL LABS GRADE sends the hostname you type to Qualys SSL Labs, whose servers
scan the site: use it only on sites you have permission to test.

## Running the tests

```bash
pip install -e ".[dev]"
pytest -q
```

1249 tests, all offline: recorded or mocked responses, a fake terminal, macOS
and Windows faked with their tools' recorded output and the Windows API
structures built byte by byte, and fake DNS servers, sockets and Windows
console. They press every button on every tab and every documented key, in
both cases. One test opens netzilla's real window; it is skipped where there
is no display, and GitHub runs it on Windows with every build of
netzilla.exe. No network calls, no root, no packets sent to the devices on
your LAN, and no real key is ever used or printed.

## Scope, on purpose

netzilla diagnoses *networks*, not people. There's no username-enumeration,
email/phone-lookup or credential-harvesting tooling in here. The one
exception is CREDS, which only checks *your own* password or address against
Have I Been Pwned. Nothing on the WIFI tab associates with, deauthenticates or
attacks anyone's network; DEVICES, PORTS and PACKETS are for networks you run.

## License and credits

MIT. Some of what netzilla ships and asks has licences of its own:
`netzilla --licenses` prints them all, and each release carries
`THIRD-PARTY-NOTICES.txt` beside `netzilla.exe` with the licences of Python
and every library inside it.

- Bluetooth company identifiers and service UUIDs come from
  [bluetooth-numbers](https://github.com/koenvervloesem/bluetooth-numbers)
  (MIT), built on Nordic Semiconductor's
  [Bluetooth Numbers Database](https://github.com/NordicSemiconductor/bluetooth-numbers-database)
  (BSD-3-Clause).
- The MAC vendor table is the [IEEE](https://standards-oui.ieee.org/)
  Registration Authority's public registry.
- This product uses the NVD API but is not endorsed or certified by the NVD.
- Breach data from [Have I Been Pwned](https://haveibeenpwned.com), under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Hardware lifecycle dates from [EOSL.ai](https://eosl.ai).
- SSL LABS GRADE uses Qualys SSL Labs under the
  [Qualys SSL Labs Terms of Use](https://www.ssllabs.com/about/terms.html).
- IP LOOKUP: [IP Geolocation by DB-IP](https://db-ip.com), under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), for the network
  and organisation in IPLogs' answers.

<details>
<summary><b>Credits:</b> everything netzilla uses that other people made
(also SETTINGS → CREDITS in the app, and <code>netzilla --credits</code>)</summary>

netzilla is released under the MIT License, and it is built on other people's work. These are the data, services, libraries and tools it uses, with the licence or terms each comes under. `netzilla --licenses` prints the licence texts.

**Data that comes with netzilla.** Files inside netzilla, used offline.

| Credit | Used for | Licence or terms |
| --- | --- | --- |
| [bluetooth-numbers, by Koen Vervloesem](https://github.com/koenvervloesem/bluetooth-numbers) | Bluetooth company and service names (WIFI: BLUETOOTH, BT TRACKERS) | MIT |
| [Bluetooth Numbers Database, by Nordic Semiconductor](https://github.com/NordicSemiconductor/bluetooth-numbers-database) | the numbers bluetooth-numbers is built on | BSD-3-Clause |
| [IEEE Registration Authority](https://standards-oui.ieee.org/) | who made a device, from its MAC address (MAC, LAN, WIFI, CAPTURE); netzilla --update-oui downloads a fresh copy | the public MA-L, MA-M and MA-S registries |
| [JetBrains Mono, by the JetBrains Mono Project Authors](https://github.com/JetBrains/JetBrainsMono) | the font of netzilla's own window and netzilla.exe | SIL Open Font License 1.1 (data/fonts/OFL.txt) |

**Online services.** What you look up goes to these services, each under its own terms. Several free tiers are for personal or non-commercial use only: read their terms before using netzilla for work. netzilla is not affiliated with or endorsed by any of them.

| Credit | Used for | Licence or terms |
| --- | --- | --- |
| [abuse.ch](https://abuse.ch/terms-of-use/) | URLhaus, ThreatFox, MalwareBazaar, Feodo Tracker and SSLBL (THREAT); netzilla urlhaus and --update-urlhaus | free Auth-Key; not-for-profit use under abuse.ch's terms; Feodo Tracker and SSLBL are CC0 |
| [AbuseIPDB](https://www.abuseipdb.com/legal) | abuse reports for an address or a network (IP LOOKUP) | free account; free plans are for non-commercial use |
| [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | the Known Exploited Vulnerabilities catalog (THREAT, DISCOVERY) | CC0 |
| [Cloudflare](https://speed.cloudflare.com) | RUN SPEED TEST (SPEED), DNS over HTTPS (DNS/WHOIS) and the NTP check's time server (DIAG) | free, no account; Cloudflare's terms of use |
| [crt.sh, by Sectigo](https://crt.sh) | Certificate Transparency search (SSL/TLS, THREAT) | free |
| [DB-IP](https://db-ip.com) | the network and organisation in IPLogs' answers (IP LOOKUP) | CC BY 4.0: IP Geolocation by DB-IP |
| [endoflife.date](https://endoflife.date) | software support dates (LIFECYCLE, netzilla software) | MIT |
| [EOSL.ai](https://eosl.ai) | hardware end-of-sale and end-of-life dates (LIFECYCLE) | credited and linked as EOSL.ai asks; 10 lookups a day without a key |
| [FIRST](https://www.first.org/epss/) | EPSS exploit-probability scores (THREAT, DISCOVERY) | free |
| [Google Public DNS](https://developers.google.com/speed/public-dns) | DNS over HTTPS (DNS/WHOIS) | free |
| [GreyNoise Community](https://www.greynoise.io/terms) | whether an address is scanning the internet (IP LOOKUP) | free account: internal business or non-commercial use |
| [Have I Been Pwned](https://haveibeenpwned.com) | the breach list and Pwned Passwords (CREDS) | breach data from haveibeenpwned.com, CC BY 4.0 |
| [IANA](https://www.iana.org) | where a WHOIS lookup starts (DNS/WHOIS) | public |
| [ip-api.com](https://ip-api.com/docs/legal) | geolocation and your public address (IP LOOKUP, DISCOVERY, FLOW, DASH) | free for non-commercial use, over plain HTTP |
| [IPLogs](https://iplogs.com/terms) | the VPN, proxy and Tor check (IP LOOKUP) | free, no key |
| [MAC Vendors](https://macvendors.com/terms-of-service) | a MAC's maker when the IEEE registry has none (MAC) | free up to 1,000 a day; non-commercial use |
| [NIST National Vulnerability Database](https://nvd.nist.gov) | CVE details (THREAT, DISCOVERY) | This product uses the NVD API but is not endorsed or certified by the NVD. |
| [Ookla Speedtest](https://www.speedtest.net/about/eula) | OOKLA TEST (SPEED), through Ookla's speedtest CLI or speedtest-cli, if you install one | Ookla's licence: personal, non-commercial use, yours to accept |
| [OutageDeck](https://outagedeck.com/terms) | live status of cloud and SaaS vendors (STATUS, netzilla status) | free without an account; answers keep their source |
| [Quad9](https://www.quad9.net) | DNS over HTTPS (DNS/WHOIS) | free |
| [Qualys SSL Labs](https://www.ssllabs.com/about/terms.html) | SSL LABS GRADE (SSL/TLS) | Qualys SSL Labs Terms of Use: non-commercial, and only sites you have permission to test |
| [RDAP: rdap.org and the registries it points to](https://rdap.org) | who holds a domain, an address or an AS (DNS/WHOIS, THREAT, DISCOVERY) | each registry's terms |
| [RIPEstat, by the RIPE NCC](https://stat.ripe.net) | BGP routes, prefixes and AS data (BGP/ASN, DISCOVERY) | free; commercial use needs the RIPE NCC's written permission |
| [Shodan InternetDB](https://internetdb.shodan.io) | open ports and known CVEs of an address (DISCOVERY) | free for non-commercial use |
| [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) | IP-to-ASN mapping over DNS (BGP/ASN, DIAG; DISCOVERY when RIPEstat can't answer, FLOW in work mode) | free |
| [VirusTotal](https://www.virustotal.com) | reputation of addresses, domains, URLs and file hashes (IP LOOKUP, DNS/WHOIS, THREAT) | free public API: not for commercial use |

**Libraries.** netzilla is written in Python and built on these libraries. pip installs them beside netzilla; netzilla.exe carries them inside it, with their licence texts in its THIRD-PARTY-NOTICES.txt.

| Credit | Used for | Licence or terms |
| --- | --- | --- |
| [Python, by the Python Software Foundation](https://www.python.org) | the language netzilla is written in | PSF License |
| [Textual, by Textualize](https://github.com/Textualize/textual) | the interface | MIT |
| [Rich, by Textualize](https://github.com/Textualize/rich) | styled text, panels and tables | MIT |
| [HTTPX and HTTP Core, by Encode](https://www.python-httpx.org) | every web request | BSD-3-Clause |
| [h11](https://github.com/python-hyper/h11) | HTTP/1.1 for HTTP Core | MIT |
| [AnyIO](https://github.com/agronholm/anyio) | networking underneath HTTPX | MIT |
| [idna](https://github.com/kjd/idna) | international domain names | BSD-3-Clause |
| [certifi](https://github.com/certifi/python-certifi) | the certificate authorities HTTPS trusts | MPL-2.0 |
| [Pillow](https://python-pillow.org) | pixel graphs, the banner and the window's text | MIT-CMU |
| [FreeType, inside Pillow](https://freetype.org) | draws the window's font | FreeType License: portions of this software are copyright © The FreeType Project (www.freetype.org). All rights reserved. |
| [bleak](https://github.com/hbldh/bleak) | Bluetooth (WIFI: BLUETOOTH, BT TRACKERS) | MIT |
| [dbus-fast](https://github.com/bluetooth-devices/dbus-fast) | bleak's way to BlueZ on Linux | MIT |
| [PyWinRT](https://github.com/pywinrt/pywinrt) | bleak on Windows (winrt-runtime and the winrt-Windows packages) | MIT |
| [PyObjC](https://github.com/ronaldoussoren/pyobjc) | bleak on macOS (pyobjc-core and the pyobjc-framework packages) | MIT |
| [markdown-it-py, mdit-py-plugins and mdurl, by Executable Books](https://github.com/executablebooks/markdown-it-py) | Markdown, for Rich and Textual | MIT |
| [linkify-it-py](https://github.com/tsutsu3/linkify-it-py) | links in Markdown, for Textual | MIT |
| [Pygments](https://pygments.org) | syntax colours, for Rich and Textual | BSD-2-Clause |
| [platformdirs](https://github.com/tox-dev/platformdirs) | where Textual keeps its files | MIT |
| [typing_extensions](https://github.com/python/typing_extensions) | newer typing features on older Pythons | PSF-2.0 |
| [tomli](https://github.com/hukkin/tomli) | reads config.toml on Python 3.10 | MIT |
| [exceptiongroup and async-timeout](https://github.com/agronholm/exceptiongroup) | for AnyIO and bleak on Python 3.10 | MIT and Apache-2.0 |
| [speedtest-cli, if you install it](https://github.com/sivel/speedtest-cli) | OOKLA TEST without Ookla's own CLI | Apache-2.0 |
| [Tcl/Tk](https://www.tcl-lang.org) | netzilla's own window, through Python's tkinter | Tcl/Tk licence (BSD-style) |
| [OpenSSL](https://www.openssl.org) | HTTPS, inside Python | Apache-2.0 |
| [SQLite](https://sqlite.org) | the answer cache, inside Python | public domain |
| [PyInstaller](https://pyinstaller.org) | builds netzilla.exe; its bootloader is inside it | GPL-2.0 with the bootloader exception |

**Tools it runs, if you have them.** netzilla runs these programs when they are installed. They are not part of netzilla: they come with your system or your package manager, each under its own licence.

| Credit | Used for | Licence or terms |
| --- | --- | --- |
| ping, traceroute, tracepath and mtr | reachability and paths (DIAG, DASH) | your system's |
| dig (BIND) and whois | DNS and WHOIS (DNS/WHOIS, BGP/ASN) | your system's |
| openssl | OPENSSL HANDSHAKE (SSL/TLS) | your system's |
| ip, ss, iw, nmcli, arp and arping | interfaces, Wi-Fi and the LAN (INT, WIFI, LAN) | your system's |
| bluetoothctl (BlueZ) | Bluetooth on Linux (WIFI) | your system's |
| [tshark (Wireshark) and tcpdump; Npcap on Windows](https://www.wireshark.org) | CAPTURE and FLOW | your system's |
| snmpget and snmpbulkwalk (Net-SNMP) | SNMP polls (LAN) | your system's |
| iftop, vnstat and bmon | bandwidth views (INT) | your system's |
| xclip, xsel and wl-copy; pbcopy and clip.exe | F4's copy to the clipboard | your system's |
| netsh and route; system_profiler and networksetup | the same jobs on Windows and on macOS | your system's |

</details>

netzilla is an independent project and isn't affiliated with, endorsed by,
or sponsored by any of the data providers it queries. Only scan or enumerate
infrastructure you own or are explicitly authorized to test.
