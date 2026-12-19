"""Ports: the interfaces the core depends on (hexagonal architecture).

Every external system sits behind one of these. Real adapters (crt.sh,
Shodan InternetDB, OpenAI) and lab adapters (fixture data for the synthetic
company) implement the same interface, so the pipeline cannot tell them apart.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable, Protocol


@dataclass(frozen=True)
class Observation:
    source: str            # 'crtsh', 'dns', 'rdap', 'internetdb', 'lab', ...
    subject: str           # hostname, IP or URL the observation is about
    signal: str            # what kind of fact this is
    payload: dict[str, Any]
    observed_at: datetime


class CertificateLog(Protocol):
    def names_for(self, domain: str) -> Iterable[Observation]: ...


class DnsResolver(Protocol):
    def resolve(self, name: str) -> Iterable[Observation]: ...
    def records(self, name: str) -> Iterable[Observation]: ...      # TXT and MX


class Registry(Protocol):
    """RDAP for domains and IP blocks."""
    def lookup(self, query: str) -> Iterable[Observation]: ...


class ScanIndex(Protocol):
    """Read-only access to data someone else already scanned (passive)."""
    def host(self, ip: str) -> Iterable[Observation]: ...


class HttpProbe(Protocol):
    """ACTIVE: sends one ordinary GET to the host. Only ever called for hosts
    inside an approved active-check scope (see Tenant.active_allowed)."""
    def fetch(self, host: str) -> Iterable[Observation]: ...


class PivotSearch(Protocol):
    """Find other hosts sharing a weak identifier (favicon hash, logo, CDN account).

    Results are HINTS. They can never confirm ownership on their own.
    """
    def related(self, host: str) -> Iterable[Observation]: ...


class VulnerabilityFeed(Protocol):
    def changed_since(self, since: datetime) -> Iterable[dict[str, Any]]: ...


class LanguageModel(Protocol):
    """Classify and explain only. Never returns a decision the rules act on directly."""
    def complete_json(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]: ...


class EvidenceStore(Protocol):
    def append(self, tenant_id: str, obs: Observation, asset_id: str | None) -> int: ...


class EventBus(Protocol):
    def publish(self, stream: str, event: dict[str, Any]) -> None: ...
