"""Notifications and responsible disclosure.

Two different things, kept apart on purpose:

* Notifications tell the bank's own team that something changed. Each alert is routed by a fixed
  rule (urgent now, or in the daily digest) to the channels in the tenant's `notifications:` block.
  Every notification lands in an outbox. Email is recorded, never sent: this server has no mail
  relay. A chat webhook (Slack/Teams-compatible JSON) is delivered only if WATCHTOWER_NOTIFY_WEBHOOK
  is set; otherwise it is recorded as simulated.

* A disclosure tells someone *outside* the team (the bank's security contact when Watchtower is run by
  an outsider, a vendor, a registrar's abuse desk) about a real problem. Watchtower only drafts it:
  the facts it observed, the evidence hashes, the fix, and what it did NOT do. A person reviews and
  sends it. The draft never contains exploit steps, because none were ever run.
"""
from __future__ import annotations

import json
import os
import queue
import threading
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# alert kind -> urgency. Anything not listed is not notified (it stays on the Alerts page).
URGENT = {"new_kev", "reopened"}
DIGEST = {"rescan", "fix_verified", "resolved", "new_asset", "new_finding", "kev_clear", "rescan_skipped"}
OUTBOX_MAX = 500


def urgency(alert: dict[str, Any]) -> str | None:
    k = alert.get("kind")
    if k in URGENT:
        return "urgent"
    if k == "new_finding" and alert.get("queue") == "fix":
        return "urgent"                                  # a new must-fix issue does not wait for the digest
    if k in DIGEST:
        return "digest"
    return None


class Outbox:
    def __init__(self, path: Path, webhook: str | None = None) -> None:
        self.path = Path(path)
        self.webhook = webhook if webhook is not None else os.environ.get("WATCHTOWER_NOTIFY_WEBHOOK", "")
        self.lock = threading.Lock()
        self.items: list[dict[str, Any]] = []
        if self.path.exists():
            try:
                self.items = json.loads(self.path.read_text())
            except ValueError:
                self.items = []
        self.q: queue.Queue = queue.Queue()
        if self.webhook:
            threading.Thread(target=self._deliver_loop, name="notify", daemon=True).start()

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.items[-OUTBOX_MAX:], default=str))
        tmp.replace(self.path)

    def add(self, item: dict[str, Any]) -> dict[str, Any]:
        item = {"id": uuid.uuid4().hex[:10], "created": datetime.now(timezone.utc).isoformat(), **item}
        with self.lock:
            self.items.append(item)
            self._save()
        return item

    def for_tenant(self, tenant: str, limit: int = 100) -> list[dict[str, Any]]:
        return [i for i in reversed(self.items) if i.get("tenant") == tenant][:limit]

    # ---- routing --------------------------------------------------------------
    def route(self, alert: dict[str, Any], routes: dict[str, Any] | None) -> list[dict[str, Any]]:
        """Record one outbox entry per channel this alert goes to."""
        u = urgency(alert)
        if not u or not routes:
            return []
        out = []
        subject = ("[Watchtower] " + ("URGENT: " if u == "urgent" else "") + alert["title"])[:200]
        body = alert["title"] + (f"\n{alert['detail']}" if alert.get("detail") else "") + \
            (f"\nScore {alert['score']}, queue {alert['queue']}." if alert.get("score") is not None else "")
        for addr in routes.get("email") or []:
            out.append(self.add({"tenant": alert["tenant"], "alert_id": alert["id"], "kind": "notification",
                                 "urgency": u, "channel": "email", "to": addr, "subject": subject, "body": body,
                                 "status": "recorded", "status_note": "no mail relay on this server"}))
        chat = routes.get("chat")
        if chat:
            item = self.add({"tenant": alert["tenant"], "alert_id": alert["id"], "kind": "notification",
                             "urgency": u, "channel": "chat", "to": chat, "subject": subject, "body": body,
                             "status": "queued" if self.webhook else "simulated",
                             "status_note": "" if self.webhook else "WATCHTOWER_NOTIFY_WEBHOOK not set"})
            if self.webhook:
                self.q.put(item)
            out.append(item)
        return out

    def _deliver_loop(self) -> None:
        while True:
            item = self.q.get()
            try:
                req = urllib.request.Request(self.webhook, data=json.dumps({"text": f"{item['subject']}\n{item['body']}"}).encode(),
                                             headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=10) as r:      # noqa: S310 - operator-set URL
                    ok = 200 <= r.status < 300
                status, note = ("sent", "") if ok else ("failed", f"HTTP {r.status}")
            except Exception as e:  # noqa: BLE001 - a chat outage never breaks scanning
                status, note = "failed", type(e).__name__
            with self.lock:
                item["status"], item["status_note"] = status, note
                self._save()


# ---- disclosure drafts ------------------------------------------------------------
def _when(iso: str | None) -> str:
    if not iso:
        return "see evidence timestamps"
    try:
        return datetime.fromisoformat(iso).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return iso

def disclosure_draft(finding: dict[str, Any], asset: dict[str, Any] | None, evidence: list[dict[str, Any]],
                     tenant_name: str, contact: dict[str, Any], scan_finished: str | None) -> dict[str, Any]:
    """A responsible-disclosure notice built only from what the scan observed."""
    where = finding["asset_key"].split(":", 1)[1]
    kind = finding["kind"]
    if kind == "vendor_path":
        to = "the vendor's security contact (check its security.txt, or ask your vendor manager)"
        audience = "vendor"
    elif kind.startswith("lookalike"):
        to = "the registrar's or host's abuse desk (from the domain's registration record)"
        audience = "abuse desk"
    else:
        to = contact.get("contact") or "the organisation's security contact"
        audience = "security team"
    lines = [
        f"To: {to}",
        f"Subject: Security issue on {where} ({finding['title']})",
        "",
        f"Hello {audience},",
        "",
        f"While monitoring the internet-facing systems of {tenant_name}, we observed the following:",
        "",
        f"  What:  {finding['title']}",
        f"  Where: {where}",
        f"  When:  {_when(scan_finished)}",
    ]
    if finding.get("cve"):
        lines.append(f"  CVE:   {finding['cve']}" + (f" ({finding['product']} {finding['version']})" if finding.get("version") else ""))
    lines += ["", "Why we believe this:"] + [f"  - {w}" for w in finding.get("why", []) if not w.startswith("action:")]
    actions = [w[len("action: "):] for w in finding.get("why", []) if w.startswith("action:")]
    lines += ["", "Suggested fix:", f"  - {actions[0]}" if actions else "  - " + FIX.get(kind, "review and remediate")]
    lines += ["", "Evidence (each record is hash-chained; hashes let you confirm we have not altered it):"]
    for r in evidence[:6]:
        lines.append(f"  #{r['id']} {r['signal']} on {r['subject']}, {_when(r['observed_at'])}, sha256 {r['hash'][:16]}…")
    lines += ["", "What we did NOT do: no exploitation, no login attempts, no intrusive scanning. "
              "Everything above comes from public sources" + (" and ordinary requests a browser would make." if asset and (asset.get("http_title") or asset.get("tls")) else "."),
              "We will not share this with anyone else until you confirm a fix or 90 days pass, whichever is first.",
              "", "Regards,", "Watchtower operator"]
    return {"to": to, "audience": audience, "subject": lines[1][len("Subject: "):], "body": "\n".join(lines)}


FIX = {
    "vulnerability": "upgrade to a fixed version; if that is not possible today, take the service off the internet",
    "exposed_admin_panel": "move the admin login behind the VPN or an IP allow-list",
    "exposed_database": "close the port to the internet; allow only application servers",
    "exposed_remote_admin": "close RDP/SSH to the internet; use a VPN or bastion",
    "exposed_api_docs": "remove public API documentation or require login",
    "non_production_exposed": "restrict test systems to the internal network or VPN",
    "dangling_dns": "delete the DNS record, or reclaim the cloud resource it points to",
    "domain_lapse_risk": "renew the domain and turn on auto-renew",
    "domain_no_transfer_lock": "ask the registrar to set clientTransferProhibited",
    "email_dmarc_not_enforced": "move DMARC to p=quarantine, then p=reject",
    "email_dmarc_missing": "publish a DMARC record, starting with p=none and moving to p=reject",
    "third_party_script_no_sri": "add a Subresource Integrity hash to the script tag, or self-host it",
    "legacy_still_serving": "redirect the old-domain host to the current domain, or retire it",
    "pqc_not_ready": "enable TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768)",
    "pqc_stopgap": "enable hybrid post-quantum key exchange; keep P-384 as the fallback",
    "weak_certificate": "reissue the certificate with a 2048-bit+ RSA or P-256+ key and SHA-256",
}
