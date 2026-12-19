"""TLS / post-quantum readiness: grading, the hand-built ClientHello, scope gating,
and real handshakes against local OpenSSL servers."""
from __future__ import annotations

import datetime
import socket
import ssl
import struct
import threading
from dataclasses import replace

import pytest

from watchtower.adapters import tls_probe as tp
from watchtower.cli import build, run_all
from watchtower.domain.tls import grade
from watchtower.pipeline.tls import TlsStage
from watchtower.report import snapshot
from watchtower.tenant import load_tenant


# ---- grading -------------------------------------------------------------------
@pytest.mark.parametrize("info,status", [
    ({"version": "TLSv1.3", "pq_hybrid": True, "p384": True}, "ready"),
    ({"version": "TLSv1.3", "pq_hybrid": False, "p384": True}, "stopgap"),
    ({"version": "TLSv1.3", "pq_hybrid": False, "p384": False}, "not_ready"),
    ({"version": "TLSv1.2", "pq_hybrid": None, "p384": None}, "not_ready"),
    ({"version": "TLSv1.3", "pq_hybrid": None, "p384": True}, "unknown"),
    ({"version": "TLSv1.3", "pq_hybrid": False, "p384": None}, "unknown"),
])
def test_grade(info, status):
    assert grade(info)["status"] == status


def test_grade_notes_and_weak_certificates():
    g = grade({"version": "TLSv1.3", "pq_hybrid": True, "p384": True, "cert_key": "ECDSA P-256",
               "legacy_versions": ["TLSv1.0"]})
    assert any("P-256" in n for n in g["notes"]) and any("TLSv1.0" in n for n in g["notes"])
    assert grade({"version": "TLSv1.3", "cert_key": "RSA 1024", "cert_sig_hash": "sha1"})["weak_certificate"] == [
        "certificate key RSA 1024 is below 2048 bits", "certificate signed with SHA1"]
    assert grade({"version": "TLSv1.3", "cert_key": "RSA 2048", "cert_sig_hash": "sha256"})["weak_certificate"] == []


# ---- the hand-built ClientHello -------------------------------------------------
def test_mlkem_key_is_well_formed():
    ek = tp.mlkem768_encaps_key()
    assert len(ek) == 1184
    body = ek[:1152]
    for i in range(0, 1152, 3):                 # every 12-bit coefficient must be < q = 3329
        a = body[i] | ((body[i + 1] & 0x0F) << 8)
        b = (body[i + 1] >> 4) | (body[i + 2] << 4)
        assert a < 3329 and b < 3329
    assert len(tp.key_share_for(tp.X25519MLKEM768)) == 1216
    assert len(tp.key_share_for(tp.SECP384R1)) == 97


def test_client_hello_offers_exactly_one_group():
    ch = tp.client_hello("bank.example", tp.X25519MLKEM768)
    assert ch[:3] == b"\x16\x03\x01" and ch[5] == 1
    assert struct.pack("!HHH", 0x000A, 4, 2) + struct.pack("!H", tp.X25519MLKEM768) in ch
    assert b"bank.example" in ch


def _server_hello(group: int, version: int = 0x0304, random: bytes | None = None) -> bytes:
    exts = struct.pack("!HHH", 0x002B, 2, version) + struct.pack("!HHH", 0x0033, 2, group)
    body = b"\x03\x03" + (random or b"\x11" * 32) + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def test_parse_server_reply():
    assert tp.parse_server_reply(_server_hello(0x11EC)) == {"result": "server_hello", "group": 0x11EC}
    assert tp.parse_server_reply(_server_hello(0x0018, random=tp.HRR_RANDOM))["result"] == "hello_retry"
    assert tp.parse_server_reply(_server_hello(0x0018, version=0x0303))["result"] == "tls12"
    assert tp.parse_server_reply(b"\x15\x03\x03\x00\x02\x02\x28") == {"result": "alert", "alert": 40}
    assert tp.parse_server_reply(b"")["result"] == "no_reply"


# ---- scope gating -----------------------------------------------------------------
def test_probe_refuses_outside_scope():
    with pytest.raises(PermissionError):
        list(tp.TlsProbe(allowed=lambda h: False).inspect("netbanking.example"))


def test_no_permission_means_no_handshakes():
    t = replace(load_tenant("demo-bank"), active_scope="none")
    p, _ = build(t, True, None, lambda m: None)
    p.run()

    class Spy:
        calls = 0

        def inspect(self, host):
            Spy.calls += 1
            return []

    st = TlsStage(p, Spy())
    st.run()
    assert Spy.calls == 0
    assert any("not checked" in g and "written permission" in g for g in p.gaps)


# ---- the lab ----------------------------------------------------------------------
@pytest.fixture(scope="module")
def lab_snap():
    from watchtower.report import lab_evaluation

    p = run_all("demo-bank", lab=True, progress=lambda m: None, ai=False)
    snap = snapshot(p, mode="lab", include_evidence=False)
    snap["evaluation"] = lab_evaluation(p)
    return snap


def test_lab_grades_and_findings(lab_snap):
    hosts = {h["host"]: h["status"] for h in lab_snap["tls"]["hosts"]}
    assert hosts == {"tls-ready.demo.bank.example": "ready", "tls-stopgap.demo.bank.example": "stopgap",
                     "tls-old.demo.bank.example": "not_ready"}
    kinds = {(f["kind"], f["asset_key"]): f for f in lab_snap["findings"]}
    assert ("pqc_not_ready", "host:tls-old.demo.bank.example") in kinds
    assert ("pqc_stopgap", "host:tls-stopgap.demo.bank.example") in kinds
    assert not any(k[1] == "host:tls-ready.demo.bank.example" for k in kinds)
    for (kind, _), f in kinds.items():
        if kind.startswith("pqc_"):
            assert f["queue"] == "plan"
            assert "CIAD-2026-0063" in {t["number"] for t in f["compliance"]}
    assert lab_snap["evaluation"]["tls"] == [3, 3]


# ---- real handshakes against local OpenSSL servers -----------------------------------
def _cert(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    k = ec.generate_private_key(ec.SECP384R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30)).sign(k, hashes.SHA384()))
    path = tmp_path / "c.pem"
    path.write_bytes(c.public_bytes(serialization.Encoding.PEM) + k.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(path)


def _serve(cert, maxv=None, curve=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert)
    if maxv:
        ctx.maximum_version = maxv
    if curve:
        ctx.set_ecdh_curve(curve)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                ctx.wrap_socket(c, server_side=True).close()
            except (ssl.SSLError, OSError):
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s, s.getsockname()[1]


def _probe(port):
    info = tp.ordinary_handshake("localhost", port, "127.0.0.1")
    if info["version"] == "TLSv1.3":
        info["pq_hybrid"] = tp.offer_group("localhost", tp.X25519MLKEM768, port, "127.0.0.1")["accepted"]
        info["p384"] = tp.offer_group("localhost", tp.SECP384R1, port, "127.0.0.1")["accepted"]
    return grade(info)


def _openssl_has_mlkem():
    v = ssl.OPENSSL_VERSION_INFO
    return v[:2] >= (3, 5)


@pytest.mark.parametrize("kw,status", [
    (dict(curve="secp384r1"), "stopgap"),
    (dict(curve="prime256v1"), "not_ready"),
    (dict(maxv=ssl.TLSVersion.TLSv1_2), "not_ready"),
])
def test_real_servers_classical(tmp_path, kw, status):
    s, port = _serve(_cert(tmp_path), **kw)
    try:
        g = _probe(port)
        assert g["status"] == status
        assert g["cert_key"] == "ECDSA P-384"
    finally:
        s.close()


@pytest.mark.skipif(not _openssl_has_mlkem(), reason="local OpenSSL has no ML-KEM, so no PQ server to test against")
def test_real_server_post_quantum(tmp_path):
    s, port = _serve(_cert(tmp_path))
    try:
        assert _probe(port)["status"] == "ready"
    finally:
        s.close()
