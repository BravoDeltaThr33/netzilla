"""Build netzilla.exe: netzilla in a window of its own, as one Windows program.

On Windows, in the folder that holds pyproject.toml:

    py -m pip install . pyinstaller
    py packaging\\build_exe.py

and netzilla.exe is in the dist folder. GitHub builds it the same way on
every push (.github/workflows/windows-exe.yml) and keeps it with the run.

The .exe opens netzilla in its own window (netzilla.window): no terminal,
no Python to install. Windows tools that netzilla runs (ping, tracert,
netsh, nslookup…) are part of Windows already.

The .exe holds Python and the libraries netzilla uses, so it must carry
their licences too. The build writes THIRD-PARTY-NOTICES.txt: netzilla's
own licence and notices (data/THIRD-PARTY-NOTICES.txt), then the licence
texts of Python, of every library netzilla needs at run time as installed
here (from each one's own metadata), of Tcl/Tk and of PyInstaller's
bootloader. The file goes inside the .exe and beside it in dist, and the
release carries it next to the .exe.

Run on Linux or macOS it builds a netzilla program for that system instead,
which is a quick way to check that the build itself works.
"""

from __future__ import annotations

import argparse
import importlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "build" / "exe"
NOTICES = "THIRD-PARTY-NOTICES.txt"
# A licence file inside a package's metadata: LICENSE, LICENCE.md,
# COPYING.txt, NOTICE, or anything in a licenses/ folder (PEP 639).
LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|notice|copyright)", re.I)

# The details Windows shows under the .exe's Properties → Details.
VERSION_INFO = """\
VSVersionInfo(
  ffi=FixedFileInfo(filevers={numbers}, prodvers={numbers}, mask=0x3f, flags=0x0,
                    OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('FileDescription', 'netzilla'),
      StringStruct('FileVersion', '{version}'),
      StringStruct('InternalName', 'netzilla'),
      StringStruct('OriginalFilename', 'netzilla.exe'),
      StringStruct('ProductName', 'netzilla'),
      StringStruct('ProductVersion', '{version}'),
      StringStruct('LegalCopyright', 'MIT License')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""

ENTRY = '''"""netzilla.exe starts here."""
import sys

from netzilla.window import main

if __name__ == "__main__":
    sys.exit(main())
'''


# ------------------------------------------------------------ licences
def runtime_distributions(root: str = "netzilla") -> list:
    """`root` and every distribution it needs at run time, as installed in
    this Python: the libraries PyInstaller freezes into netzilla.exe.
    Requirements that only another system needs, or an extra nobody asked
    for, are left out, exactly as pip leaves them out; an extra a
    requirement does ask for (Textual's markdown-it-py[linkify]) is
    followed."""
    from importlib import metadata

    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    found: dict[str, object] = {}
    walked: dict[str, frozenset] = {}
    queue: list[tuple[str, frozenset]] = [(root, frozenset())]
    while queue:
        raw, extras = queue.pop()
        name = canonicalize_name(raw)
        if name in walked and extras <= walked[name]:
            continue
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue
        found[name] = dist
        walked[name] = walked.get(name, frozenset()) | extras
        for spec in dist.requires or []:
            requirement = Requirement(spec)
            if requirement.marker is None or any(
                    requirement.marker.evaluate({"extra": extra})
                    for extra in ("", *sorted(walked[name]))):
                queue.append((requirement.name, frozenset(requirement.extras)))
    return [found[name] for name in sorted(found)]


def credits_text() -> str:
    """netzilla's credits list (src/netzilla/credits.py), read from the
    source tree being built rather than from whatever netzilla is installed."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "_netzilla_credits", ROOT / "src" / "netzilla" / "credits.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    try:
        spec.loader.exec_module(module)
        return module.text()
    finally:
        sys.modules.pop(spec.name, None)


def licence_files(dist) -> list[tuple[str, str]]:
    """(file name, text) of each licence file a distribution's metadata
    carries, read as the package ships it."""
    texts = []
    for path in dist.files or []:
        parts = path.parts
        if not parts or not parts[0].endswith(".dist-info"):
            continue
        if "licenses" in parts[1:-1] or "license_files" in parts[1:-1] \
                or (len(parts) == 2 and LICENCE_FILE.match(parts[-1])):
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if text and text.strip():
                texts.append(("/".join(parts[1:]), text.strip()))
    return texts


def _licence_name(dist) -> str:
    meta = dist.metadata
    expression = meta.get("License-Expression")
    if expression:
        return expression
    classifiers = [c.split(" :: ")[-1] for c in meta.get_all("Classifier") or []
                   if c.startswith("License ::")]
    if classifiers:
        return ", ".join(classifiers)
    first = (meta.get("License") or "").strip().splitlines()
    return first[0][:60] if first else "see its licence below"


def _homepage(dist) -> str:
    meta = dist.metadata
    for entry in meta.get_all("Project-URL") or []:
        label, _, url = entry.partition(",")
        if label.strip().lower() in ("homepage", "home", "source", "source code",
                                     "repository", "github"):
            return url.strip()
    return (meta.get("Home-page") or "").strip()


def python_licence() -> tuple[str, str]:
    """(where, text) of the licence of the Python that netzilla.exe freezes;
    on Windows it also covers what Python bundles (OpenSSL, libffi, zlib,
    bzip2, xz, SQLite, Tcl/Tk…)."""
    import sysconfig

    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    for path in (Path(sys.base_prefix) / "LICENSE.txt",
                 Path(sysconfig.get_paths()["stdlib"]) / "LICENSE.txt",
                 Path(sys.base_prefix) / "share" / "doc" / f"python{version}" / "copyright"):
        try:
            return str(path), path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
    return "", ""


def tcl_tk_licences() -> list[tuple[str, str]]:
    """Tcl's and Tk's license.terms, when this Python has tkinter."""
    try:
        import tkinter

        library = Path(tkinter.Tcl().eval("info library"))
        version = tkinter.Tcl().eval("info tclversion")
    except Exception:
        return []
    found = []
    for folder, name in ((library, "Tcl"), (library.parent / f"tk{version}", "Tk")):
        try:
            found.append((name, (folder / "license.terms").read_text(
                encoding="utf-8", errors="replace").strip()))
        except OSError:
            continue
    return found


def third_party_notices(version: str) -> str:
    """The whole THIRD-PARTY-NOTICES.txt that goes with netzilla.exe."""
    from importlib import metadata

    rule = "=" * 76
    own = (ROOT / "LICENSE").read_text(encoding="utf-8").strip()
    package = (ROOT / "src" / "netzilla" / "data" / NOTICES).read_text(encoding="utf-8").strip()
    dists = [d for d in runtime_distributions() if d.metadata["Name"].lower() != "netzilla"]
    try:
        dists.append(metadata.distribution("pyinstaller"))
    except metadata.PackageNotFoundError:
        pass
    where, python_text = python_licence()
    tcl_tk = tcl_tk_licences()
    python = f"Python {sys.version.split()[0]}"

    lines = [
        f"netzilla {version}: licences and notices",
        "=" * len(f"netzilla {version}: licences and notices"),
        "",
        "netzilla's licence",
        "------------------",
        "",
        own,
        "",
        "",
        package,
        "",
        "",
        "netzilla's credits",
        "==================",
        "",
        credits_text().rstrip(),
        "",
        "",
        "3. WHAT IS BUILT INTO NETZILLA.EXE",
        "----------------------------------",
        "",
        "netzilla.exe is netzilla frozen with PyInstaller: PyInstaller's",
        "bootloader (GPL-2.0 with its bootloader exception, which allows this)",
        "starts the Python interpreter and the libraries below, each under its",
        "own licence. Their licence texts follow, as each one ships them.",
        "",
        f"    {python:<34}PSF-2.0 (with what Python bundles)",
    ]
    if tcl_tk:
        lines.append(f"    {'Tcl/Tk':<34}Tcl/Tk licence (BSD-style)")
    for dist in dists:
        label = f"{dist.metadata['Name']} {dist.version}"
        lines.append(f"    {label:<34}{_licence_name(dist)}")
    lines.append("")
    if any("FreeType" in text for dist in dists if dist.metadata["Name"].lower() == "pillow"
           for _name, text in licence_files(dist)):
        # The FreeType License asks for this line in the documentation.
        lines += ["Portions of this software are copyright © The FreeType Project",
                  "(www.freetype.org). All rights reserved.", ""]
    if python_text:
        lines += [rule, f"{python} ({Path(where).name})", rule, "", python_text, ""]
    else:
        lines += [rule, python, rule, "",
                  "Python Software Foundation License Version 2: "
                  "https://docs.python.org/3/license.html", ""]
    for name, text in tcl_tk:
        lines += [rule, f"{name} (license.terms)", rule, "", text, ""]
    for dist in dists:
        name = f"{dist.metadata['Name']} {dist.version}"
        home = _homepage(dist)
        lines += [rule, name + (f"  {home}" if home else ""), rule, ""]
        files = licence_files(dist)
        if not files:
            lines += [f"No licence file came with this package. Its metadata says: "
                      f"{_licence_name(dist)}.", ""]
        for filename, text in files:
            if len(files) > 1:
                lines += [f"--- {filename} ---", ""]
            lines += [text, ""]
    return "\n".join(lines).rstrip() + "\n"


def write_notices(version: str, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(third_party_notices(version), encoding="utf-8", newline="\n")
    return destination


def pyinstaller_command(version: str, icon: Path | None, onedir: bool,
                        windows: bool, notices: Path | None = None) -> list[str]:
    command = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--name", "netzilla", "--windowed",
        "--onedir" if onedir else "--onefile",
        "--distpath", str(ROOT / "dist"),
        "--workpath", str(WORK / "pyinstaller"),
        "--specpath", str(WORK),
        # netzilla's styles, tables, pictures and its font
        "--collect-data", "netzilla",
        "--collect-submodules", "netzilla",
        # Pillow finds tkinter by name for the window's picture
        "--hidden-import", "PIL.ImageTk",
        "--hidden-import", "PIL._tkinter_finder",
        # Textual loads its widgets and parts of itself by name
        "--collect-submodules", "textual",
        "--collect-data", "textual",
        # DASH and the Bluetooth check show these versions
        "--copy-metadata", "textual",
        "--copy-metadata", "bleak",
        "--exclude-module", "pytest",
        "--exclude-module", "IPython",
    ]
    if notices is not None:
        # The licences of everything inside, at the top of the bundle, where
        # the self-test looks for them.
        command += ["--add-data", f"{notices}{os.pathsep}."]
    if icon is not None:
        command += ["--icon", str(icon)]
    if windows:
        # Bluetooth on Windows goes through WinRT, loaded by name.
        command += ["--collect-submodules", "bleak",
                    "--collect-submodules", "winrt",
                    "--version-file", str(WORK / "version.txt")]
    command.append(str(WORK / "netzilla_exe.py"))
    return command


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build netzilla.exe with PyInstaller.")
    parser.add_argument("--onedir", action="store_true",
                        help="a folder with netzilla.exe and its files instead of one "
                             ".exe (starts a little faster)")
    args = parser.parse_args(argv)

    try:
        importlib.import_module("PyInstaller")
    except ImportError:
        print("PyInstaller is not installed: py -m pip install pyinstaller", file=sys.stderr)
        return 1
    try:
        from netzilla import __version__
        from netzilla.window.icon import save_ico
    except ImportError as error:
        print(f"netzilla is not installed here ({error}): py -m pip install .",
              file=sys.stderr)
        return 1

    windows = sys.platform == "win32"
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    (WORK / "netzilla_exe.py").write_text(ENTRY, encoding="utf-8")
    numbers = tuple(int(part) for part in __version__.split(".")[:3]) + (0,)
    (WORK / "version.txt").write_text(
        VERSION_INFO.format(numbers=numbers, version=__version__), encoding="utf-8")
    icon = None
    if windows or sys.platform == "darwin":
        icon = WORK / "netzilla.ico"
        save_ico(icon)

    try:
        notices = write_notices(__version__, WORK / NOTICES)
    except Exception as error:
        print(f"Could not write {NOTICES}: {error}", file=sys.stderr)
        return 1

    print(f"Building netzilla {__version__} with PyInstaller…", flush=True)
    done = subprocess.run(pyinstaller_command(__version__, icon, args.onedir, windows,
                                              notices), cwd=ROOT)
    if done.returncode:
        return done.returncode
    name = "netzilla.exe" if windows else "netzilla"
    built = ROOT / "dist" / ("netzilla" if args.onedir else "") / name
    shutil.copyfile(notices, built.parent / NOTICES)
    print(f"\nBuilt {built}\nwith {built.parent / NOTICES}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
