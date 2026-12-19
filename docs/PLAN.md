# Build plan: 16 to 28 December 2026

Deadline assumed: **28 Dec** (not yet confirmed by organisers). Day 13 is buffer.
Rule for every day: the build must run end to end at the end of the day, even if parts are thin.

| Day | Date | Build | Done when |
|---|---|---|---|
| 1 | Tue 16 | Repo, schema, core rules (ownership, version check, risk), tests, lab design | `make test` passes |
| 2 | Wed 17 | Evidence store (append-only, hashed), event bus (Redis Streams), CT + DNS + RDAP collectors | Lab seeds produce assets with evidence |
| 3 | Thu 18 | Scan-index adapters (Shodan InternetDB, Censys), ownership pipeline end to end | Lab assets get Confirmed / Probable / Review |
| 4 | Fri 19 | Fingerprints (headers, titles, paths, favicon), environment labels (prod / non-prod) | Lab Jenkins, Cleo, MOVEit, Ivanti decoys identified |
| 5 | Sat 20 | Flaw check: NVD, OSV, KEV, EPSS feeds; "new KEV entry" trigger | Jenkins decoy flagged within minutes of a KEV replay |
| 6 | Sun 21 | Vendor discovery (scripts, CNAME, SPF/MX, TXT), vendor graph, `.bank.in` legacy-domain check | Loan-page script → vendor → build server path appears |
| 7 | Mon 22 | Risk score + queues; AI layer (OpenAI adapter, classification, explanations, citation verifier) | Every finding has a verified explanation |
| 8 | Tue 23 | API + dashboard: overview, inventory, finding page | Click through one finding end to end |
| 9 | Wed 24 | Vendor graph view, alerts view, evaluation page (precision / recall vs answer key) | Accuracy numbers on screen |
| 10 | Thu 25 | Deploy to AWS (one t4g.small, SSM, Parameter Store); start scheduled AU runs if scope confirmed | Live link behind login |
| 11 | Fri 26 | Load test, measured metrics, hardening, README and architecture docs | Metrics table filled with real numbers |
| 12 | Sat 27 | PPT: problem, features, architecture, screenshots, metrics, innovations | Deck reviewed against the email's six required parts |
| 13 | Sun 28 | Buffer, final secret scan, submit on HackerEarth | Submitted |

## Fixed rules

- Passive by default. Active checks (HTTP fetch, TLS handshake) only on lab hosts, or on AU only after written permission.
- No secrets and no AU results in Git. gitleaks runs on every commit.
- Rules decide; AI explains. The AI cannot change a score, queue or verdict.
- Any genuine serious finding on AU is reported to AU immediately, not shown on stage first.
