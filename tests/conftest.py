import shutil
from pathlib import Path

import pytest

from acc.adapters.mock_firewall import MockFirewall

DEMO_FIREWALL = Path(__file__).resolve().parents[1] / "demo" / "firewall.json"


@pytest.fixture
def firewall_path(tmp_path: Path) -> Path:
    """A private copy of the demo ACL, so tests never change the real file."""
    path = tmp_path / "firewall.json"
    shutil.copy(DEMO_FIREWALL, path)
    return path


@pytest.fixture
def firewall(firewall_path: Path) -> MockFirewall:
    return MockFirewall(firewall_path)


@pytest.fixture
def state_dir(tmp_path: Path) -> Path:
    return tmp_path / "state"


@pytest.fixture
def events():
    from acc.events import MemoryEventSink

    return MemoryEventSink()


@pytest.fixture
def control(state_dir: Path, firewall: MockFirewall, events):
    from acc.gate import ChangeControl
    from acc.policy.engine import PolicyEngine
    from acc.store import ChangeStore

    return ChangeControl(ChangeStore(state_dir), PolicyEngine.load(), firewall, events=events)


@pytest.fixture
def audit(state_dir: Path):
    from acc.audit.log import AuditLog

    return AuditLog(state_dir / "audit.db")


@pytest.fixture
def audited(state_dir: Path, firewall: MockFirewall, events, audit):
    """The M3 setup: every event goes to the audit log, and the demo's flows must keep working."""
    from acc.checks.post import FlowCheck, read_back_matches
    from acc.gate import ChangeControl
    from acc.policy.engine import PolicyEngine
    from acc.store import ChangeStore

    return ChangeControl(
        ChangeStore(state_dir),
        PolicyEngine.load(),
        firewall,
        events=events,
        post_checks=(read_back_matches, FlowCheck.load()),
        audit=audit,
    )
