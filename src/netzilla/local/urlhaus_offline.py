"""Offline URLhaus snapshot.

URL and host checks can keep working with no network from a snapshot of the
URLhaus database kept on this machine. netzilla does not ship one: URLhaus
data belongs to abuse.ch, whose terms of use let each user download it with
their own (free) Auth-Key but give no permission to pass it on. So the
snapshot is yours, made on your machine:

    netzilla --update-urlhaus        downloads abuse.ch's export with the
                                     Auth-Key on SETTINGS (or in
                                     NETZILLA_ABUSECH_AUTH_KEY)
    netzilla --import-urlhaus FILE   loads an export you downloaded yourself

Either one writes ~/.config/netzilla/urlhaus.csv.gz (%APPDATA%\\netzilla on
Windows). The live API (clients/urlhaus.py) is still preferred when it is
reachable; the snapshot is the fallback, and is labelled with its age
wherever it is used. Without one, the fallback says how to get it.

Accepted import formats (all published by abuse.ch):
    * the CSV export       '#' comment lines, then
                           id,dateadded,url,url_status,last_online,threat,
                           tags,urlhaus_link,reporter (tags comma-joined)
    * the JSON dump        {"<id>": [{"url", "url_status", "threat", "tags",
                                      "dateadded", "last_online", "reporter",
                                      "urlhaus_link"}], ...}, or a list of
                           such records
    * either one inside a .zip
    * the plain-text URL list (one URL per line, '#' comments)

The snapshot's own CSV columns:
    id, url, url_status, threat, tags(|-joined), date_added, last_online, reporter
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import zipfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote, urlsplit

# abuse.ch's file exports (since 21 October 2026) carry the Auth-Key in the
# URL path; the old public address answers 410 Gone. "recent" is the URLs
# added in the last 30 days. The key is never printed: EXPORT_URL_SHOWN is
# what netzilla says it is fetching.
EXPORT_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
EXPORT_URL_SHOWN = EXPORT_URL.format(key="<your Auth-Key>")
GET_A_KEY = "https://auth.abuse.ch/"

# How to add URLhaus to netzilla, step by step. THREAT -> URLHAUS SNAPSHOT
# shows this while there is no snapshot; README.txt section 4 and README.md
# say the same in more words.
SETUP_STEPS = (
    "1. Get a free abuse.ch Auth-Key: sign in at https://auth.abuse.ch/ and\n"
    "   take the Auth-Key from your profile there.\n"
    "2. Paste it on SETTINGS (F2) into 'abuse.ch Auth-Key (URLhaus)' and press\n"
    "   SAVE SETTINGS; TEST KEYS checks it. URLHAUS CHECK, IOC LOOKUP and\n"
    "   FIRST-SEEN TIMELINE now ask URLhaus, ThreatFox and MalwareBazaar live.\n"
    "3. For the offline copy, run this in a terminal:\n"
    "       netzilla --update-urlhaus\n"
    "   It downloads the URLs added to URLhaus in the last 30 days. abuse.ch\n"
    "   asks for one download every 5 minutes at most.\n"
    "4. Or sign in at https://urlhaus.abuse.ch/api/, download a dump there\n"
    "   yourself (CSV or JSON; the full one covers 90 days) and load it with:\n"
    "       netzilla --import-urlhaus FILE\n"
    "5. URLHAUS SNAPSHOT shows its date and size, and so does DASH. Run step 3\n"
    "   again whenever you want it fresher."
)

# The CSV export's columns, for a file whose header line is missing.
CSV_COLUMNS = ("id", "dateadded", "url", "url_status", "last_online", "threat",
               "tags", "urlhaus_link", "reporter")

# Hosts that serve content for millions of unrelated users. A URLhaus hit on
# the host alone says very little — only the exact URL matters there.
SHARED_PLATFORMS = {
    "raw.githubusercontent.com", "github.com", "objects.githubusercontent.com",
    "gitlab.com", "bitbucket.org", "cdn.discordapp.com", "discord.com",
    "drive.google.com", "docs.google.com", "storage.googleapis.com",
    "firebasestorage.googleapis.com", "dropbox.com", "www.dropbox.com",
    "dl.dropboxusercontent.com", "onedrive.live.com", "1drv.ms",
    "img1.wsimg.com", "pastebin.com", "transfer.sh", "files.catbox.moe",
    "s3.amazonaws.com", "blob.core.windows.net", "mediafire.com",
    "www.mediafire.com", "t.me", "cdn.jsdelivr.net",
}


def user_snapshot_path() -> Path:
    from ..config import DEFAULT_CONFIG_DIR

    return DEFAULT_CONFIG_DIR / "urlhaus.csv.gz"


@dataclass(frozen=True)
class Entry:
    id: str
    url: str
    url_status: str
    threat: str
    tags: tuple[str, ...]
    date_added: str
    last_online: str
    reporter: str

    @property
    def host(self) -> str:
        return host_of(self.url)

    def as_api_dict(self) -> dict:
        """Shape it like a URLhaus API url entry so one renderer serves both."""
        return {
            "id": self.id,
            "url": self.url,
            "url_status": self.url_status,
            "threat": self.threat,
            "tags": list(self.tags),
            "date_added": self.date_added,
            "last_online": self.last_online,
            "reporter": self.reporter,
            "urlhaus_reference": (
                f"https://urlhaus.abuse.ch/url/{self.id}/" if self.id else ""
            ),
        }


class Snapshot:
    """The loaded snapshot. Its counts are ready at once; the URL and host
    indexes (two URL parses per entry) are built on the first lookup, so the
    DASH tab's "N URLs, newest …" line costs almost nothing. An empty one
    (no snapshot on this machine) has `available` False."""

    def __init__(self, entries: list[Entry], path: Path | None) -> None:
        self.path = path
        self._entries = entries
        self._by_url: dict[str, list[Entry]] | None = None
        self._by_host: dict[str, list[Entry]] | None = None
        self.count = len(entries)
        self.online = sum(1 for e in entries if e.url_status == "online")
        dates = [e.date_added for e in entries if e.date_added]
        self.newest = max(dates) if dates else ""
        self.oldest = min(dates) if dates else ""

    @property
    def available(self) -> bool:
        """True when there is a snapshot with at least one URL to answer from."""
        return self.count > 0

    def _index(self) -> None:
        by_url: dict[str, list[Entry]] = {}
        by_host: dict[str, list[Entry]] = {}
        for entry in self._entries:
            normal, host = _normal_and_host(entry.url)
            by_url.setdefault(normal, []).append(entry)
            by_host.setdefault(host, []).append(entry)
        self._by_url, self._by_host = by_url, by_host

    @property
    def by_url(self) -> dict[str, list[Entry]]:
        if self._by_url is None:
            self._index()
        return self._by_url  # type: ignore[return-value]

    @property
    def by_host(self) -> dict[str, list[Entry]]:
        if self._by_host is None:
            self._index()
        return self._by_host  # type: ignore[return-value]

    def lookup_url(self, url: str) -> list[Entry]:
        return list(self.by_url.get(normalise_url(url), []))

    def lookup_host(self, host: str) -> list[Entry]:
        return list(self.by_host.get(host.strip().lower().rstrip("."), []))

    def describe(self) -> list[tuple[str, object]]:
        return [
            ("Snapshot file", str(self.path) if self.path else "none"),
            ("URLs recorded", f"{self.count:,}"),
            ("Still online at capture", f"{self.online:,}"),
            ("Distinct hosts", f"{len(self.by_host):,}"),
            ("Newest entry", self.newest or "—"),
            ("Oldest entry", self.oldest or "—"),
        ]


# ---------------------------------------------------------------- helpers
def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _normal_and_host(url: str) -> tuple[str, str]:
    """normalise_url() and host_of() from a single parse."""
    url = (url or "").strip()
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return url, ""
    if not parts.scheme or not parts.netloc:
        return url, host
    normal = f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path or '/'}" + (
        f"?{parts.query}" if parts.query else ""
    )
    return normal, host


def normalise_url(url: str) -> str:
    """Match URLs the way people paste them: scheme and host case-insensitive."""
    url = (url or "").strip()
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.scheme or not parts.netloc:
        return url
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path or '/'}" + (
        f"?{parts.query}" if parts.query else ""
    )


def is_shared_platform(host: str) -> bool:
    host = host.lower()
    return host in SHARED_PLATFORMS or any(
        host.endswith("." + shared) for shared in SHARED_PLATFORMS
    )


# ---------------------------------------------------------------- loading
def active_path() -> Path | None:
    """The snapshot on this machine, if --update-urlhaus or --import-urlhaus
    has made one. netzilla itself ships none."""
    user = user_snapshot_path()
    return user if user.exists() else None


@lru_cache(maxsize=1)
def snapshot() -> Snapshot:
    path = active_path()
    if path is None:
        return Snapshot([], None)
    try:
        with gzip.open(path, "rt", encoding="utf-8", newline="") as handle:
            entries = [
                Entry(
                    id=row[0], url=row[1], url_status=row[2], threat=row[3],
                    tags=tuple(t for t in row[4].split("|") if t),
                    date_added=row[5], last_online=row[6], reporter=row[7],
                )
                for row in csv.reader(handle)
                if len(row) >= 8
            ]
    except (OSError, EOFError, csv.Error):
        return Snapshot([], path)
    return Snapshot(entries, path)


def reload() -> None:
    snapshot.cache_clear()


# ---------------------------------------------------------------- importing
def parse_dump(raw: bytes) -> list[Entry]:
    """Parse any supported abuse.ch export into entries."""
    if raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = [n for n in archive.namelist() if not n.endswith("/")]
            if not names:
                raise ValueError("The zip archive is empty.")
            raw = archive.read(names[0])

    text = raw.decode("utf-8", "replace").lstrip("\ufeff")
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        return _parse_json_dump(json.loads(stripped))
    if _looks_like_csv(text):
        return _parse_csv_export(text)
    return _parse_text_list(text)


def _parse_json_dump(data) -> list[Entry]:
    """The JSON dump: {"<id>": [record, ...]}, or a plain list of records
    that carry their own "id"."""
    if isinstance(data, list):
        data = {str(r.get("id", index)): [r] for index, r in enumerate(data)
                if isinstance(r, dict)}
    if not isinstance(data, dict):
        raise ValueError("That JSON file is not a URLhaus dump.")
    entries = []
    for entry_id, records in data.items():
        for record in records if isinstance(records, list) else [records]:
            if not isinstance(record, dict) or not record.get("url"):
                continue
            entries.append(
                Entry(
                    id=str(entry_id),
                    url=str(record["url"]),
                    url_status=str(record.get("url_status") or "unknown"),
                    threat=str(record.get("threat") or "malware_download"),
                    tags=tuple(str(t) for t in (record.get("tags") or [])),
                    date_added=str(record.get("dateadded") or "")[:19],
                    last_online=str(record.get("last_online") or "")[:19],
                    reporter=str(record.get("reporter") or ""),
                )
            )
    if not entries:
        raise ValueError("No URL records found in that JSON file.")
    return entries


def _csv_header(text: str) -> list[str] | None:
    """The column names from the CSV export's '# id,dateadded,url,…' line."""
    for line in text.splitlines()[:40]:
        line = line.strip()
        if not line.startswith("#"):
            if line:
                break
            continue
        names = line.lstrip("#").strip()
        low = names.lower()
        if low.startswith("id,") and ",url," in f",{low},":
            return [n.strip().lower() for n in next(csv.reader([names]))]
    return None


def _looks_like_csv(text: str) -> bool:
    """The CSV export rather than the plain URL list: it has the column line,
    or its first record is quoted and has a URL in one of several fields."""
    if _csv_header(text):
        return True
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith('"'):
            return False
        try:
            fields = next(csv.reader([line]))
        except csv.Error:
            return False
        return len(fields) >= 5 and any("://" in f for f in fields)
    return False


def _parse_csv_export(text: str) -> list[Entry]:
    columns = _csv_header(text) or list(CSV_COLUMNS)
    rows = csv.reader(line for line in text.splitlines()
                      if line.strip() and not line.lstrip().startswith("#"))
    entries = []
    for row in rows:
        # abuse.ch writes "None" for a field it has no value for.
        record = dict(zip(columns, ("" if field.strip().lower() in ("none", "null")
                                    else field.strip() for field in row)))
        url = record.get("url", "")
        if "://" not in url:
            continue
        tags = record.get("tags", "")
        entries.append(
            Entry(
                id=record.get("id", ""),
                url=url,
                url_status=record.get("url_status") or "unknown",
                threat=record.get("threat") or "malware_download",
                tags=tuple(t.strip() for t in tags.replace("|", ",").split(",")
                           if t.strip() and t.strip().lower() != "none"),
                date_added=record.get("dateadded", "")[:19],
                last_online=record.get("last_online", "")[:19],
                reporter=record.get("reporter", ""),
            )
        )
    if not entries:
        raise ValueError("No URL records found in that CSV file.")
    return entries


def _parse_text_list(text: str) -> list[Entry]:
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "://" not in line:
            continue
        entries.append(
            Entry(
                id="", url=line, url_status="listed", threat="malware_download",
                tags=(), date_added="", last_online="", reporter="",
            )
        )
    if not entries:
        raise ValueError("No URLs found — is this a URLhaus export?")
    return entries


def write_snapshot(entries: list[Entry], destination: Path) -> int:
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_suffix(".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8", newline="", compresslevel=9) as handle:
        writer = csv.writer(handle)
        for e in entries:
            writer.writerow([
                e.id, e.url, e.url_status, e.threat, "|".join(e.tags),
                e.date_added, e.last_online, e.reporter,
            ])
    tmp.replace(destination)
    reload()
    return len(entries)


def import_file(source: Path, destination: Path | None = None) -> int:
    """Import a URLhaus export saved on disk. Returns the entry count."""
    entries = parse_dump(Path(source).read_bytes())
    return write_snapshot(entries, destination or user_snapshot_path())


class DownloadError(RuntimeError):
    """A download that failed, with the Auth-Key already taken out of the
    message."""


def _redact(text: str, secret: str) -> str:
    if not secret:
        return text
    for form in {secret, quote(secret, safe="")}:
        text = text.replace(form, "<your Auth-Key>")
    return text


def update_from_abusech(auth_key: str = "", timeout: float = 180.0) -> int:
    """Download abuse.ch's URLhaus export with the user's own Auth-Key and
    replace the snapshot on this machine. Returns the entry count.

    The key goes in the URL path, as abuse.ch asks, so every message this
    raises has it taken out, and httpx's own request log is kept quiet."""
    import logging

    import httpx

    key = (auth_key or "").strip()
    if not key:
        raise DownloadError(
            "No abuse.ch Auth-Key is set. abuse.ch hands its URLhaus exports "
            "only to Auth-Key holders: get a free key at "
            f"{GET_A_KEY}, add it on SETTINGS (F2) or in "
            "NETZILLA_ABUSECH_AUTH_KEY, then run this again."
        )
    url = EXPORT_URL.format(key=quote(key, safe=""))
    loggers = [logging.getLogger(name) for name in ("httpx", "httpcore")]
    levels = [logger.level for logger in loggers]
    for logger in loggers:
        logger.setLevel(logging.WARNING)
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            response = client.get(url)
    except httpx.HTTPError as exc:
        raise DownloadError(_redact(f"{exc.__class__.__name__}: {exc}", key)) from None
    finally:
        for logger, level in zip(loggers, levels):
            logger.setLevel(level)
    status = response.status_code
    if status in (401, 403):
        raise DownloadError(
            f"abuse.ch turned the Auth-Key down (HTTP {status}). Check it on "
            f"SETTINGS: TEST KEYS tries it, and {GET_A_KEY} shows yours."
        )
    if status == 429:
        raise DownloadError(
            "abuse.ch asks for its exports at most once every 5 minutes "
            "(HTTP 429). Try again in a few minutes."
        )
    if status != 200:
        first = (response.text or "").strip().splitlines()
        raise DownloadError(
            f"abuse.ch answered HTTP {status}"
            + (": " + _redact(first[0][:160], key) if first else ".")
        )
    return write_snapshot(parse_dump(response.content), user_snapshot_path())
