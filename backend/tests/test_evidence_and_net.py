from dataclasses import replace
from datetime import datetime, timezone

import pytest

from watchtower.evidence import InMemoryEvidenceStore
from watchtower.net import CircuitBreaker, HttpSource, SourceUnavailable
from watchtower.ports import Observation

NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)


def _obs(i: int) -> Observation:
    return Observation("test", f"h{i}.example", "cert_name", {"n": i}, NOW)


def test_chain_is_intact_after_appends():
    s = InMemoryEvidenceStore()
    for i in range(5):
        s.append("t", _obs(i), f"host:h{i}")
    assert s.verify_chain("t") == (True, None)


def test_editing_a_past_record_is_detected():
    s = InMemoryEvidenceStore()
    for i in range(5):
        s.append("t", _obs(i))
    s._records[2] = replace(s._records[2], payload={"n": 999})   # tamper with record 3
    assert s.verify_chain("t") == (False, 3)


def test_deleting_a_record_is_detected():
    s = InMemoryEvidenceStore()
    for i in range(5):
        s.append("t", _obs(i))
    del s._records[1]
    ok, _ = s.verify_chain("t")
    assert not ok


def test_tenants_have_separate_chains():
    s = InMemoryEvidenceStore()
    s.append("a", _obs(1))
    s.append("b", _obs(2))
    s.append("a", _obs(3))
    assert s.verify_chain("a")[0] and s.verify_chain("b")[0]


def test_circuit_opens_after_repeated_failures_and_recovers():
    t = [0.0]
    cb = CircuitBreaker(failure_threshold=2, cooldown_s=60, clock=lambda: t[0])
    cb.failure(); cb.failure()
    assert not cb.allow()
    t[0] = 61
    assert cb.allow()            # half-open after cooldown
    cb.success()
    assert cb.allow() and cb.failures == 0


def test_http_source_raises_source_unavailable_instead_of_returning_nothing():
    def broken_opener(*a, **k):
        raise TimeoutError("crt.sh timed out")

    src = HttpSource("crt.sh", min_interval_s=0, retries=2, sleep=lambda s: None, opener=broken_opener)
    with pytest.raises(SourceUnavailable):
        src.get_json("https://crt.sh/?q=x&output=json")
