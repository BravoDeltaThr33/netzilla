"""Tests for netzilla 4.9.1: minimum versions that leave out known
vulnerabilities.

  * Pillow 13.0 or later on Python 3.11 and newer (13.0 fixes every Pillow
    advisory known when 4.9.1 was made); Python 3.10, which Pillow 13 no
    longer supports, gets 12.3, the newest Pillow it can run
  * setuptools 84.1 or later to build netzilla, pytest 9.0.3 or later for
    the tests
  * the version is 4.9.1 everywhere it is written

Nothing here touches the network.
"""

from __future__ import annotations

import pathlib
import sys

import pytest
from packaging.markers import Marker
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from netzilla import __version__

ROOT = pathlib.Path(__file__).resolve().parent.parent
PYPROJECT = ROOT / "pyproject.toml"

if not PYPROJECT.exists():
    pytest.skip("pyproject.toml is not next to the tests", allow_module_level=True)

PROJECT = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))


def _requirements(names: list[str]) -> list[Requirement]:
    return [Requirement(text) for text in names]


def _for_python(requirements: list[Requirement], name: str, python: str) -> list[Requirement]:
    """The requirements on `name` that apply on Python `python`."""
    environment = {"python_version": python, "python_full_version": python + ".0"}
    return [r for r in requirements
            if r.name.lower() == name and (r.marker is None or r.marker.evaluate(environment))]


def _floor(requirement: Requirement) -> Version:
    floors = [Version(spec.version) for spec in requirement.specifier if spec.operator == ">="]
    assert floors, f"{requirement} has no minimum version"
    return max(floors)


RUNTIME = _requirements(PROJECT["project"]["dependencies"])


def test_version_is_491():
    assert __version__ == "4.9.1"
    assert PROJECT["project"]["version"] == __version__


@pytest.mark.parametrize("python", ["3.11", "3.12", "3.13", "3.14"])
def test_pillow_13_on_python_311_and_later(python):
    pillow = _for_python(RUNTIME, "pillow", python)
    assert len(pillow) == 1
    assert _floor(pillow[0]) >= Version("13.0")


def test_pillow_123_on_python_310():
    pillow = _for_python(RUNTIME, "pillow", "3.10")
    assert len(pillow) == 1
    assert _floor(pillow[0]) >= Version("12.3")
    # Pillow 13 needs Python 3.11, so a 13.0 floor here would stop netzilla
    # installing on 3.10 at all.
    assert pillow[0].specifier.contains("12.3.0")


def test_every_supported_python_gets_a_pillow():
    lowest = SpecifierSet(PROJECT["project"]["requires-python"])
    assert lowest.contains("3.10")
    for minor in range(10, 15):
        assert len(_for_python(RUNTIME, "pillow", f"3.{minor}")) == 1, f"3.{minor}"


def test_pillow_markers_split_at_311():
    markers = sorted(str(r.marker) for r in RUNTIME if r.name.lower() == "pillow")
    assert markers == [str(Marker('python_version < "3.11"')),
                       str(Marker('python_version >= "3.11"'))]


def test_setuptools_build_floor():
    build = _requirements(PROJECT["build-system"]["requires"])
    setuptools = [r for r in build if r.name == "setuptools"]
    assert len(setuptools) == 1
    assert _floor(setuptools[0]) >= Version("84.1")


def test_pytest_dev_floor():
    dev = _requirements(PROJECT["project"]["optional-dependencies"]["dev"])
    pytest_req = [r for r in dev if r.name == "pytest"]
    assert len(pytest_req) == 1
    assert _floor(pytest_req[0]) >= Version("9.0.3")


def test_installed_pillow_meets_the_floor():
    PIL = pytest.importorskip("PIL")
    python = f"{sys.version_info.major}.{sys.version_info.minor}"
    pillow = _for_python(RUNTIME, "pillow", python)[0]
    assert Version(PIL.__version__) >= _floor(pillow)


def test_installed_pytest_meets_the_floor():
    assert Version(pytest.__version__) >= Version("9.0.3")


def test_no_older_floors_left():
    text = PYPROJECT.read_text(encoding="utf-8")
    for old in ('"pillow>=10.1"', '"setuptools>=68"', '"pytest>=8.0"'):
        assert old not in text


def test_docs_name_491():
    readme_txt = (ROOT / "README.txt").read_text(encoding="utf-8")
    assert " netzilla 4.9.1\n" in readme_txt
    assert " 4.9.1 — " in readme_txt
    assert "netzilla-4.9.1.tar.gz" in readme_txt
    assert "Version 4.9.1." in (ROOT / "README.md").read_text(encoding="utf-8")
    friend = (ROOT / "INSTALL-FOR-FRIEND.txt").read_text(encoding="utf-8")
    assert "Installing netzilla 4.9.1" in friend
    assert "netzilla-4.9.1-friend.tar.gz" in friend
    assert "4.9.0" not in friend
