import tomllib
from pathlib import Path

import acc


def test_package_version_matches_pyproject():
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    assert acc.__version__ == tomllib.loads(pyproject.read_text())["project"]["version"] == "0.1.0"
