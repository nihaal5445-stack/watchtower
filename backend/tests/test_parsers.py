"""Parsers are tested against payloads shaped like the real crt.sh and RDAP responses."""
from datetime import datetime, timezone

from watchtower.adapters.crtsh import parse_crtsh
from watchtower.adapters.rdap import parse_rdap_domain, parse_rdap_ip

NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)

CRTSH_ROWS = [
    {"id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": "bank.example",
     "name_value": "bank.example\nwww.bank.example", "not_before": "2026-10-01T00:00:00",
     "not_after": "2026-12-30T00:00:00"},
    {"id": 2, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": "*.bank.example",
     "name_value": "*.bank.example\nadmin@bank.example", "not_before": "2025-01-01T00:00:00",
     "not_after": "2025-04-01T00:00:00"},
    {"id": 3, "issuer_name": "x", "name_value": "www.bank.example\nevil.example.org",
     "not_after": "2026-06-01T00:00:00"},
]


def test_crtsh_dedupes_and_filters_foreign_names():
    obs = {o.subject: o for o in parse_crtsh("bank.example", CRTSH_ROWS, NOW) if o.signal == "cert_name"}
    assert set(obs) == {"bank.example", "www.bank.example"}
    assert "evil.example.org" not in obs                # not under the seed
    assert obs["www.bank.example"].payload["cert_id"] == 1   # most recent cert kept
    assert obs["www.bank.example"].payload["cert_count"] == 2


def test_wildcard_is_reported_separately_not_as_a_host():
    obs = parse_crtsh("bank.example", [CRTSH_ROWS[1]], NOW)
    assert [(o.subject, o.signal) for o in obs] == [("bank.example", "cert_wildcard")]
    assert obs[0].payload["expired"]


def test_name_covered_by_a_newer_wildcard_is_not_expired():
    rows = [{"id": 1, "name_value": "www.bank.example", "not_after": "2024-01-01T00:00:00"},
            {"id": 2, "name_value": "*.bank.example", "not_after": "2027-06-01T00:00:00"}]
    www = next(o for o in parse_crtsh("bank.example", rows, NOW) if o.subject == "www.bank.example")
    assert not www.payload["expired"] and www.payload["covered_by_wildcard"]


def test_old_cert_without_wildcard_cover_is_expired():
    rows = [{"id": 1, "name_value": "old.bank.example", "not_after": "2024-01-01T00:00:00"}]
    assert parse_crtsh("bank.example", rows, NOW)[0].payload["expired"]


RDAP_IP = {
    "handle": "NET-198-51-100-0-1", "name": "BANK-NET", "startAddress": "198.51.100.0",
    "endAddress": "198.51.100.255", "country": "IN",
    "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                                     ["fn", {}, "text", "Example Bank Ltd"]]]}],
}


def test_rdap_ip_extracts_org_and_cidr_from_range():
    o = parse_rdap_ip("198.51.100.7", RDAP_IP, NOW)[0]
    assert o.payload["org"] == "Example Bank Ltd"
    assert o.payload["cidrs"] == ["198.51.100.0/24"]


def test_rdap_domain_detects_redaction():
    data = {"entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]]},
                         {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Some Registrar"]]]}],
            "events": [{"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}]}
    o = parse_rdap_domain("bank.example", data, NOW)[0]
    assert o.payload["redacted"] and o.payload["registrant"] is None
    assert o.payload["registrar"] == "Some Registrar"
    assert o.payload["expires"] == "2027-01-01T00:00:00Z"


def test_rdap_not_found_is_an_answer():
    assert parse_rdap_ip("192.0.2.1", None, NOW)[0].payload == {"found": False}
