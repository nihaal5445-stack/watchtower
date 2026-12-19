"""Append-only, hash-chained evidence store (event sourcing).

Each record's hash covers the previous record's hash plus its own canonical
content, so editing or deleting any past record breaks the chain and
`verify_chain` reports exactly where.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .ports import Observation

GENESIS = "0" * 64


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def record_hash(prev_hash: str, body: dict[str, Any]) -> str:
    return hashlib.sha256((prev_hash + canonical(body)).encode()).hexdigest()


@dataclass(frozen=True)
class EvidenceRecord:
    id: int
    tenant_id: str
    asset_key: str | None
    source: str
    subject: str
    signal: str
    payload: dict[str, Any]
    observed_at: str
    prev_hash: str
    hash: str

    def body(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id, "asset_key": self.asset_key, "source": self.source,
            "subject": self.subject, "signal": self.signal, "payload": self.payload,
            "observed_at": self.observed_at,
        }


class InMemoryEvidenceStore:
    """Used by tests and the offline lab. Same contract as the Postgres store."""

    def __init__(self) -> None:
        self._records: list[EvidenceRecord] = []
        self._last_hash: dict[str, str] = {}

    def append(self, tenant_id: str, obs: Observation, asset_key: str | None = None) -> int:
        observed = obs.observed_at.astimezone(timezone.utc).isoformat()
        body = {
            "tenant_id": tenant_id, "asset_key": asset_key, "source": obs.source,
            "subject": obs.subject, "signal": obs.signal, "payload": obs.payload,
            "observed_at": observed,
        }
        prev = self._last_hash.get(tenant_id, GENESIS)
        h = record_hash(prev, body)
        rec = EvidenceRecord(len(self._records) + 1, tenant_id, asset_key, obs.source, obs.subject,
                             obs.signal, obs.payload, observed, prev, h)
        self._records.append(rec)
        self._last_hash[tenant_id] = h
        return rec.id

    def get(self, evidence_id: int) -> EvidenceRecord:
        return self._records[evidence_id - 1]

    def for_subject(self, subject: str) -> list[EvidenceRecord]:
        return [r for r in self._records if r.subject == subject]

    def all(self, tenant_id: str) -> list[EvidenceRecord]:
        return [r for r in self._records if r.tenant_id == tenant_id]

    def verify_chain(self, tenant_id: str) -> tuple[bool, int | None]:
        """Returns (ok, id of the first broken record)."""
        prev = GENESIS
        for r in self.all(tenant_id):
            if r.prev_hash != prev or record_hash(prev, r.body()) != r.hash:
                return False, r.id
            prev = r.hash
        return True, None


class PostgresEvidenceStore:
    """Production store. The schema forbids UPDATE/DELETE on the evidence table."""

    def __init__(self, dsn: str) -> None:
        import psycopg  # imported lazily so the core runs without a database

        self._conn = psycopg.connect(dsn, autocommit=False)

    def append(self, tenant_id: str, obs: Observation, asset_key: str | None = None) -> int:
        observed = obs.observed_at.astimezone(timezone.utc).isoformat()
        body = {
            "tenant_id": tenant_id, "asset_key": asset_key, "source": obs.source,
            "subject": obs.subject, "signal": obs.signal, "payload": obs.payload,
            "observed_at": observed,
        }
        with self._conn.transaction(), self._conn.cursor() as cur:
            # Serialise appends per tenant so the chain stays linear.
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (tenant_id,))
            cur.execute("SELECT hash FROM evidence WHERE tenant_id=%s ORDER BY id DESC LIMIT 1", (tenant_id,))
            row = cur.fetchone()
            prev = row[0] if row else GENESIS
            h = record_hash(prev, body)
            cur.execute(
                """INSERT INTO evidence (tenant_id, source, signal, payload, observed_at, prev_hash, hash)
                   VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s) RETURNING id""",
                (tenant_id, obs.source, obs.signal,
                 canonical({**obs.payload, "_subject": obs.subject, "_asset_key": asset_key}),
                 observed, prev, h),
            )
            return cur.fetchone()[0]


def now() -> datetime:
    return datetime.now(timezone.utc)
