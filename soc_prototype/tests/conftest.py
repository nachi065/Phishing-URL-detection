"""Keep the test suite offline: the RDAP domain-age call answers "unknown"
unless a test replaces it with its own stub."""

import pytest

from socguard.features import HostLookup


@pytest.fixture(autouse=True)
def _no_rdap(monkeypatch):
    monkeypatch.setattr(HostLookup, "_domain_age", lambda self, d: -1)
