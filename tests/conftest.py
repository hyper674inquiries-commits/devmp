import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "python"))

import fixtures  # noqa: E402


@pytest.fixture(scope="session")
def snaps():
    """Built once per session: name -> Snapshot."""
    return {name: fixtures.build(name) for name in fixtures.FUNCTIONS}
