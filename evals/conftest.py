import os

import pytest


@pytest.fixture(autouse=True)
def _no_acc_settings_leak(monkeypatch):
    """Each scenario sets its own ACC_* settings; none may come from the shell running pytest."""
    for key in [k for k in os.environ if k.startswith("ACC_") and k != "ACC_EVAL_ARTIFACTS"]:
        if key != "ACC_MODEL":
            monkeypatch.delenv(key, raising=False)
