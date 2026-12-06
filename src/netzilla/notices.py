"""netzilla's licence and the third-party notices (`netzilla --licenses`).

data/THIRD-PARTY-NOTICES.txt carries the notices that the data netzilla
ships (Bluetooth numbers, the IEEE OUI registry, the window's font) and the
online services it asks want shown; the credits list (credits.py) follows
it, naming everything netzilla uses. netzilla.exe carries a longer copy,
made when the .exe is built (packaging/build_exe.py), that adds the licence
of every library frozen into it: Python, Textual, Rich, httpx, Pillow and
the rest.
"""

from __future__ import annotations

import sys
from pathlib import Path

FILENAME = "THIRD-PARTY-NOTICES.txt"
NOTICES = Path(__file__).resolve().parent / "data" / FILENAME


def bundled() -> Path | None:
    """The full notices inside netzilla.exe (or another frozen build)."""
    base = getattr(sys, "_MEIPASS", None)
    if not getattr(sys, "frozen", False) or not base:
        return None
    path = Path(base) / FILENAME
    return path if path.is_file() else None


def licence() -> str:
    """netzilla's own MIT License: from its installed metadata, or from the
    source tree it runs from."""
    try:
        from importlib import metadata

        dist = metadata.distribution("netzilla")
        for name in ("licenses/LICENSE", "LICENSE", "license_files/LICENSE"):
            text = dist.read_text(name)
            if text and text.strip():
                return text.strip()
    except Exception:
        pass
    source = Path(__file__).resolve().parents[2] / "LICENSE"
    try:
        return source.read_text(encoding="utf-8").strip()
    except OSError:
        return "netzilla is released under the MIT License."


def text() -> str:
    """Everything `netzilla --licenses` prints."""
    full = bundled()
    if full is not None:
        return full.read_text(encoding="utf-8")
    try:
        notices = NOTICES.read_text(encoding="utf-8").strip()
    except OSError:
        notices = f"({FILENAME} is missing from this installation.)"
    from . import credits

    heading = "netzilla's licence"
    listing = "netzilla's credits"
    return (f"{heading}\n{'=' * len(heading)}\n\n{licence()}\n\n\n{notices}\n\n\n"
            f"{listing}\n{'=' * len(listing)}\n\n{credits.text()}")


__all__ = ["FILENAME", "NOTICES", "bundled", "licence", "text"]
