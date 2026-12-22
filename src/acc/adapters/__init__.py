"""Device adapters. Each one can snapshot, apply, read back and restore a config."""

from acc.adapters.base import AdapterError, DeviceAdapter, Diff, Snapshot, config_hash
from acc.adapters.mock_firewall import MockFirewall, Rule

__all__ = [
    "AdapterError",
    "DeviceAdapter",
    "Diff",
    "MockFirewall",
    "Rule",
    "Snapshot",
    "config_hash",
]
