# Watchtower

**AI-assisted external attack surface management, built for a bank and its supply chain.**

Watchtower finds what a bank exposes on the internet using public data only, proves which
assets are really its own, scores what to fix first, follows the links into its vendors' systems,
and explains every finding in plain language. It files each finding against the RBI and CERT-In
requirement it is evidence for, checks readiness for post-quantum TLS, tracks fixes across rescans,
and drafts responsible-disclosure notices. Rules make every decision; a language model only writes
the explanation, and a verifier checks each sentence against the evidence.

**The problem.** A bank's attack surface is bigger than its asset register: forgotten test systems,
old-domain pages, lapsing registrations, subdomains pointing at deleted cloud resources, and vendors
whose scripts run on the bank's own login pages. Attackers find these from public data. Watchtower
finds them first, from the same public data, and tells the team what to fix, why, and by when.

**Live demo:** https://dpn7vq4kiu1i1.cloudfront.net (synthetic bank; open during evaluation)

· **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

· **Results and benchmarks:** [docs/METRICS.md](docs/METRICS.md)

· **AWS deployment:** [deploy/aws/README.md](deploy/aws/README.md)

## Results at a glance

| | |
|---|---|
| Attribution on the lab answer key | **100%** precision, **100%** recall, **6 of 6** look-alike traps rejected |
| Findings (right CVE, status and queue) | **20 of 20** |
| AI explanations (gpt-4o-mini) | **20 of 20** passed the verifier; injected "report as safe" text ignored, and blocked when a test model obeyed it |
| "A new exploited CVE was announced: are we affected?" | **~12 ms** across 10,000 assets |
| Live API on AWS (t4g.small) | **~620 req/s**, p95 under 40 ms at 20 concurrent clients, **0 errors** in 47,701 requests |
| Origin reachable without CloudFront | **no**; no SSH, secrets in Parameter Store |
| TLS post-quantum grading on the lab | **3 of 3** (ready, stopgap, not ready) |
| Exposures on the lab answer key | **16 correct, 0 false, 0 missed** |
| Automated tests | **192 passing** |

## Quick start (2 minutes, no keys needed)

```
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -q
python -m watchtower.cli discover --tenant demo-bank --lab
uvicorn watchtower.api.main:app --port 8000
```
That runs the 192 tests, scans the synthetic bank and prints its accuracy report, then serves the
dashboard at http://localhost:8000. Requires Python 3.11+. Docker users: `cp .env.example .env && docker compose up -d --build`, then open http://localhost/.

## What it does

1. **Discover** hostnames, wildcard zones and servers from certificate logs, DNS, RDAP and a public scan index.
2. **Attribute** each asset with scored evidence: Confirmed, Probable, Candidate or Review. Look-alikes are never claimed.
3. **Fingerprint** software, version, environment (production or test) and function.
4. **Check flaws** against CISA KEV, NVD version ranges and EPSS; no visible version means "verify", never a guess.
5. **Map vendors** from page scripts, CNAMEs, SPF/MX and DNS verification records, and flag exploited
   vendor systems that can alter code on the bank's own pages.
6. **Find brand and domain risk:** lookalike domains (phishing, parked, unrelated), expiring or unlocked
   domains, subdomain takeovers, live test zones.
7. **Score and route** findings (five factors, 100 points) into Fix, Verify & fix, Review and Plan queues.
8. **Alert** when CISA adds an exploited flaw that hits the inventory, and when a new scan differs from the last.
9. **Map to regulation:** each finding is filed against the RBI (Small Finance Banks) Cybersecurity
   Directions 2026, the `.bank.in` circular and CERT-In directions; reporting obligations are flagged
   separately, for a person to confirm. DMARC and `.bank.in` checks use DNS only.
10. **Grade post-quantum readiness** of TLS against CERT-In advisory CIAD-2026-0063 (hybrid ML-KEM, P-384
   interim). A handshake is an active check, so it runs only inside the approved scope.
11. **Report:** urgent alerts go out at once and the rest in a daily digest (email recorded, chat via
   webhook). For a real vulnerability, Watchtower drafts a responsible-disclosure notice from the
   evidence, addressed to the bank, the vendor or the registrar's abuse desk; a person sends it.
12. **Monitor and track fixes:** tenants are rescanned on a schedule (`monitoring.rescan_hours`). Each finding
   can be marked fixed, accepted (with a reason and an end date) or false positive; the decision carries
   over to later scans, which verify a fix only when the issue is gone and flag a fix that did not hold.
13. **Explain** each finding with AI, checked sentence by sentence; every claim links to hash-chained evidence.

## Principles

- **Passive by default.** Watchtower reads what public sources already collected. It never scans, probes or
  exploits anything outside an approved scope list, and never touches vendors or lookalike domains.
- **Rules decide, AI explains.** Language models cannot change any score, queue or ownership status.
- **Honest about uncertainty.** Every asset and finding carries its evidence, and every run lists what it could not see.

## Layout

```
backend/watchtower/
  domain/      pure rules: ownership, version check, risk score (no I/O)
  ports.py     interfaces the core depends on
  adapters/    implementations: data sources, LLM, storage
  pipeline/    discovery, fingerprint, vendors, domains, lookalikes, assess
  ai/          grounded explanations, verifier, model adapters
  api/         FastAPI app and scan manager
  report.py    one JSON snapshot per run (read by CLI, API and dashboard)
web/dashboard/ static dashboard (no build step, no third-party scripts)
db/schema.sql  PostgreSQL schema
config/        tenant configuration (seed domains, context)
lab/           synthetic test company and its answer key
docs/          architecture and measured results
deploy/aws/    one-command AWS deployment (CloudFront, Session Manager, Parameter Store)
```

## Run the tests

```
cd backend && python -m pytest -q
```

## Try it (command line)

```
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

python -m watchtower.cli discover --tenant demo-bank --lab
python -m watchtower.cli discover --tenant demo-bank --lab --explanations
python -m watchtower.cli discover --tenant demo-bank --lab --real-ai
python -m watchtower.cli discover --domain example.org
python -m watchtower.cli discover --domain big.example --max-names 100
python -m watchtower.cli discover --tenant demo-bank --lab --json run.json
python -m watchtower.cli kev-replay
python -m watchtower.cli explain mft.demo.bank.example
```

In order: the synthetic bank with its accuracy report; the same with every explanation printed;
explanations from your real model instead of the scripted one; a live passive run (certificate logs,
DNS, RDAP, InternetDB); a capped run for very large domains; a run saved as a JSON snapshot for the
dashboard; a lab replay of a new KEV entry ("are we affected?"); how one finding's score was built.

Settings are read from the environment, then `~/.watchtower.env`, then `.env` (see `.env.example`).
Set `NVD_API_KEY` (free from NIST) to raise NVD's rate limit.
AI explanations: set `LLM_PROVIDER=openai`, `OPENAI_API_KEY` and `OPENAI_MODEL_SMALL` (or the `groq` equivalents).
With no model configured, every explanation falls back to a deterministic template; nothing else changes.
In lab runs the default model is a scripted, deliberately gullible one, to prove the verifier works;
`--real-ai` swaps in your configured model. Never commit the output of a live run.

## Dashboard and API

```
cd backend
uvicorn watchtower.api.main:app --port 8000
```

Then open http://localhost:8000 (API docs at http://localhost:8000/api/docs).

On first start the server runs the lab scan so the dashboard has data. From the dashboard you can
run a lab scan, import a snapshot saved with `--json`, export the current one, and (only when
`WATCHTOWER_ALLOW_LIVE=1`) start a passive scan of a domain.

| Endpoint | What it returns |
|---|---|
| `GET /api/health` | liveness (no token needed) |
| `GET /api/config` | tenants, whether live scans and a real model are available |
| `GET/POST /api/scans` | list scans / start one (`{"tenant":"demo-bank","lab":true}` or `{"domain":"..."}`) |
| `POST /api/scans/import` | load a snapshot written by `--json` |
| `GET /api/scans/{id}` | status, progress, summary, gaps, AI stats, evaluation (`latest` works as an id) |
| `GET /api/scans/{id}/findings[/{F1}]` | findings; one finding with its asset and evidence records |
| `GET /api/scans/{id}/assets` | inventory, filter by `ownership`, `kind`, `environment`, `q` |
| `GET /api/scans/{id}/vendors`, `/zones`, `/lookalikes` | supply chain, wildcard zones, lookalike domains |
| `GET /api/scans/{id}/evidence/{n}`, `/export` | one evidence record; the whole snapshot |
| `GET /api/alerts` | new KEV matches, new/resolved findings and new assets since the last scan |
| `POST /api/alerts/kev-replay` | lab: a new KEV entry "arrives"; the whole inventory is checked at once |
| `POST /api/alerts/kev-poll` | fetch CISA KEV now; entries not seen before are checked (first call records a baseline) |
| `POST /api/scans/{id}/findings/{F1}/triage` | record a decision: `{"status":"fixed"}`, `accepted` (note required, `until` optional, max 365 days), `false_positive` (note required) or `open` |
| `GET /api/triage?tenant=` | every decision for a tenant, with who, when, why and its history |
| `GET /api/schedules` | tenants with scheduled rescans: last run, next due, or why paused |

Set `WATCHTOWER_KEV_POLL_HOURS=6` to check CISA's KEV list in the background every 6 hours
(needs `WATCHTOWER_ALLOW_LIVE=1`). Each new entry is matched against the inventories of the scans
run since the server started, and a match becomes an alert with a scored, explained finding.

Scheduled rescans run while the server is up (`WATCHTOWER_SCHEDULER=0` turns them off). Each one
raises a summary alert ("2 new, 1 fix verified, 1 gone"). A schedule for a real tenant stays paused
unless live scans are allowed. In the lab, rescans alternate with the lab world "a week later"
(`drift:` in `lab/world.yaml`: Grafana taken offline, DMARC enforced, a new test API left open), so
there is change to detect; accuracy is scored only on the base world. Decisions are stored in
`data/scans/triage/`, next to the saved scans and outside the repository.

Set `WATCHTOWER_API_TOKEN` on any server other people can reach: every route except
`/api/health` then needs `Authorization: Bearer <token>`, and the dashboard asks for it once per tab.

## Run the stack

```
cp .env.example .env
docker compose up -d --build
```

Fill in `.env` locally and never commit it. Only nginx on port 80 is published: open `http://localhost/`.

## Live demo

During evaluation the deployed instance runs in public demo mode: anyone can browse the synthetic bank
and run lab scans. Real-AI scans, imports and scans of real domains need the API token. All data in the
demo is synthetic (`lab/`); no real organisation is scanned.

A five-minute walkthrough:
1. **Overview:** the situation in one sentence, then the six findings to fix first.
2. Open **CVE-2024-55956 in cleo**: how the 100-point score was built, the checked AI explanation, the
   RBI references and the hash-chained evidence. Press **Draft a disclosure**.
3. Open **Admin dashboard login exposed**, add a note and **Mark fixed**. On **Fix tracking**, press
   **Rescan a week later now**: the fix is verified and a new test API is caught. Rescan the base world:
   the issue is back and flagged as a fix that did not hold.
4. **Alerts:** press **Simulate a new KEV entry** to see the whole inventory checked in milliseconds.
5. **Regulatory**, **Reporting** (scope of checks, who is told, the outbox) and **Accuracy**.

## AI and open-source use (disclosure)

- **Built with AI assistance:** Claude (Anthropic) was used as a coding assistant for design discussion,
  code, tests and documentation. Every design decision (ownership scoring, risk model, verifier rules,
  security controls) was reviewed, tested and is explained in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **AI at runtime:** an OpenAI model (gpt-4o-mini) writes finding explanations only. It never sets a score,
  queue or ownership status, and a rule-based verifier checks every sentence against the evidence.
  Without a model configured, deterministic templates are used.
- **Open source:** Python, FastAPI, Uvicorn, Pydantic, dnspython, packaging, PyYAML, cryptography, pytest,
  nginx, Docker. Dashboard typefaces: Public Sans and Newsreader (SIL Open Font License, in `web/dashboard/fonts/`).
- **Public data sources:** certificate transparency logs (crt.sh, Cert Spotter), DNS, RDAP registries,
  Shodan InternetDB, CISA KEV, NIST NVD, FIRST EPSS.

## Design and results

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): pipeline, decision rules, supply-chain paths, the AI verifier, deployment
- [docs/METRICS.md](docs/METRICS.md): accuracy on the lab answer key, AI verifier results, speed, load tests, security checks

## Deploy on AWS

One small server behind CloudFront, administered with Session Manager, secrets in Parameter Store.
See [deploy/aws/README.md](deploy/aws/README.md): upload the zip to CloudShell and run `bash setup.sh`.

## Security

- Secrets live in the environment (`~/.watchtower.env` locally, AWS SSM Parameter Store when deployed). Never in code or git.
- `gitleaks` runs as a pre-commit hook: `pre-commit install`.
- Scan snapshots live in `data/` (git-ignored) or a Docker volume, never in the repository.
- The dashboard renders everything from a scan as text, never HTML: page titles and certificate names are attacker-controlled.
- Strict Content-Security-Policy (`script-src 'self'`, no inline scripts), API token compared in constant time,
  scan requests validated (known tenants only, strict domain syntax), at most 3 scans queued.

## Licence

MIT
