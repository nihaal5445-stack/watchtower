"""Post-quantum readiness of a TLS endpoint, graded the way CERT-In's advisory
CIAD-2026-0063 (4 Dec 2026) puts it: TLS 1.3 with hybrid post-quantum key
exchange; P-384 as the interim where hybrid cannot be deployed yet.

  ready      TLS 1.3 and the server accepts X25519MLKEM768 (hybrid ML-KEM)
  stopgap    TLS 1.3, no hybrid, but P-384 key exchange accepted (the interim)
  not_ready  no TLS 1.3, or TLS 1.3 with neither hybrid nor P-384
  unknown    a probe failed part-way: we say so rather than guess

"Harvest now, decrypt later": traffic recorded today with classical key exchange
can be decrypted once a large quantum computer exists. Key exchange is what the
hybrid group fixes; certificates (authentication) are still classical everywhere
today, so the certificate key is reported as a note, not graded.
"""
from __future__ import annotations

from typing import Any

WEAK_HASHES = {"sha1", "md5"}


def grade(info: dict[str, Any]) -> dict[str, Any]:
    version = info.get("version")
    pq, p384 = info.get("pq_hybrid"), info.get("p384")
    notes: list[str] = []
    if version != "TLSv1.3":
        status = "not_ready"
        why = f"highest protocol is {version or 'unknown'}; hybrid post-quantum key exchange needs TLS 1.3"
    elif pq is True:
        status, why = "ready", "TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768) accepted"
    elif pq is None:
        status, why = "unknown", "TLS 1.3, but the post-quantum test did not complete"
    elif p384 is True:
        status, why = "stopgap", ("TLS 1.3 without post-quantum key exchange; P-384 accepted, which is "
                                  "CERT-In's interim measure")
    elif p384 is None:
        status, why = "unknown", "TLS 1.3 without post-quantum key exchange; the P-384 test did not complete"
    else:
        status, why = "not_ready", "TLS 1.3 without post-quantum key exchange or P-384"
    key = info.get("cert_key") or ""
    if key == "ECDSA P-256":
        notes.append("certificate key is ECDSA P-256, which the advisory asks to phase out")
    for legacy in info.get("legacy_versions") or []:
        notes.append(f"still accepts {legacy}")
    weak = []
    if key.startswith("RSA "):
        try:
            if int(key.split()[1]) < 2048:
                weak.append(f"certificate key {key} is below 2048 bits")
        except ValueError:
            pass
    if (info.get("cert_sig_hash") or "").lower() in WEAK_HASHES:
        weak.append(f"certificate signed with {info['cert_sig_hash'].upper()}")
    return {"status": status, "why": why, "notes": notes, "weak_certificate": weak,
            "version": version, "cipher": info.get("cipher"), "pq_hybrid": pq, "p384": p384,
            "cert_key": key or None, "cert_sig_hash": info.get("cert_sig_hash"),
            "cert_not_after": info.get("cert_not_after")}
