"""demo/run_demo.sh plays all four acts and the closing shot, with the scripted agent."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from acc.store import ChangeStore

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "demo" / "run_demo.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def run_demo(tmp_path, *args, stdin=subprocess.DEVNULL):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ACC_")}
    env["ACC_DEMO_DIR"] = str(tmp_path / "demo")
    env["PATH"] = f"{Path(sys.executable).parent}{os.pathsep}{env.get('PATH', '')}"
    env["PYTHON"] = sys.executable
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        cwd=ROOT,
        env=env,
        stdin=stdin,
        capture_output=True,
        text=True,
        timeout=300,
    )


@pytest.mark.skipif(os.name == "nt", reason="no exec bit on Windows")
def test_script_is_executable():
    # The README runs `uv run demo/run_demo.sh`, which needs the exec bit.
    assert os.access(SCRIPT, os.X_OK), f"{SCRIPT} is not executable"


def test_all_four_acts_run_end_to_end(tmp_path):
    result = run_demo(tmp_path, "--fake", "--auto-approve", "--fast")
    assert result.returncode == 0, result.stdout + result.stderr
    out = result.stdout
    assert "All four acts and the closing shot ran as expected." in out

    states = {c.id: c.state.value for c in ChangeStore(tmp_path / "demo" / "state").list()}
    assert states == {
        "CHG-0001": "verified",
        "CHG-0002": "verified",
        "CHG-0003": "blocked",
        "CHG-0004": "rolled_back",
    }
    # Act 3: the hook denied it, and without the hook the server refused it.
    assert "DENIED: CHG-0003 is blocked, not approved" in out
    assert "refused: CHG-0003 is blocked, not approved" in out
    # Act 4: the snapshot was restored, so R20 is still on the firewall.
    firewall = json.loads((tmp_path / "demo" / "firewall.json").read_text())
    assert "R20" in [rule["id"] for rule in firewall["rules"]]
    # Closing shot: intact, then broken at the edited row.
    assert "Audit chain intact" in out
    assert "Audit chain BROKEN" in result.stderr
    assert "contents do not match its hash" in result.stderr


def test_without_a_terminal_it_asks_for_auto_approve(tmp_path):
    result = run_demo(tmp_path, "--fake", "--fast")
    assert result.returncode == 2
    assert "--auto-approve" in result.stderr


def test_unknown_option_is_refused(tmp_path):
    assert run_demo(tmp_path, "--nope").returncode == 2
