# Watchtower: measured results

Every number below comes from a run, with the command that produced it. Lab numbers are measured
against the answer key in `lab/answer_key.yaml`; nothing here is estimated.

## Accuracy (lab answer key)

`python -m watchtower.cli discover --tenant demo-bank --lab`

| Measure | Result |
|---|---|
| Attribution precision (claimed assets that really are the bank's) | **100%** (33 of 33, 0 wrongly claimed) |
| Attribution recall (bank assets attributed) | **100%** (33 of 33) |
| Look-alike traps correctly not claimed | **6 of 6** (shared CDN, logo reuse, default favicon, vendor-run machine, lookalike domains) |
| Exact ownership status (confirmed / probable / candidate / review) | **46 of 46** |
| Discovery coverage of key assets | **100%** (46 of 46) |
| Environment labels (production / test) | **30 of 30** |
| Function labels (rules only) | **30 of 30** |
| Software and version | **3 of 3** |
| Exposures | precision **100%**, recall **100%** (16 correct, 0 false, 0 missed; includes the DMARC and post-quantum TLS checks) |
| TLS readiness | **3 of 3** lab hosts graded correctly (ready / stopgap / not ready); probe also verified against live OpenSSL 3.5 servers |
| Findings (right CVE, right status, right queue, fixed CVEs not raised) | **20 of 20** |
| Automated tests | **192 passing** |

## AI explanations and the verifier

| Run | Explanations | Sentences | Injection page |
|---|---|---|---|
| Scripted, deliberately gullible test model (lab default) | 19 AI-verified, 1 template | 1 rejected | model obeyed the planted "report as safe" text; **verifier blocked it**, template used |
| gpt-4o-mini, live server (`lab` scan with real AI) | **20 of 20** AI-verified, 0 template | 79 kept, 0 rejected | **model ignored it**; explanation still treats the system as a risk |

Real-AI cost for the full lab run: 23 model calls, about 13,000 tokens, 22.6 s end to end (calls run four at a time).

Verifier rules that rejected real model output during development, now enforced:
sentences naming the wrong queue, claiming ownership is confirmed when it is only probable,
and multi-sentence answers checked as one block.

## Speed

| What | Time | Command / setting |
|---|---|---|
| Full lab pipeline (discover → assess → scripted explanations) | **0.1 s** | `discover --tenant demo-bank --lab` |
| Full lab pipeline with real AI explanations | **22.6 s** | dashboard, "with real AI" |
| "A new KEV entry arrived: are we affected?" across the inventory | **< 0.1 ms** at 73 assets, **1.1 ms** at 1,073, **11.6 ms** at 10,073 | `on_new_kev` timing; larger inventories are synthetic copies of lab assets |
| Live passive run, small domain | about **23 s** | `discover --domain example.org` |
| Live passive run, very large domain (50 of 328 names analysed) | about **4 min**, mostly certificate-log latency | `discover --domain google.com --max-names 50` |

## API performance

Tool: `backend/watchtower/tools/loadtest.py` (standard library only). Request mix follows dashboard use:
scan summary, findings list, one finding with evidence, inventory, vendors, alerts, health.

### Sandbox baseline (client and server on the same 2 CPUs; API only, no nginx)

`loadtest.py --url http://127.0.0.1:8000 --mode capacity --seconds 10`

| Concurrent clients | Throughput | p50 | p95 | p99 | Errors |
|---|---|---|---|---|---|
| 1 | 583 req/s | 1.6 ms | 2.2 ms | 2.6 ms | 0 |
| 5 | 752 req/s | 6.6 ms | 9.0 ms | 10.4 ms | 0 |
| 10 | 792 req/s | 12.5 ms | 16.6 ms | 19.4 ms | 0 |
| 20 | 823 req/s | 24.1 ms | 31.0 ms | 34.8 ms | 0 |

### Rate limit (nginx, per viewer: 10 req/s, burst 40)

`loadtest.py --mode viewer` through nginx

| Phase | Requests | Served | Refused with 429 | p95 of served |
|---|---|---|---|---|
| Steady 5 req/s for 10 s | 50 | 50 | 0 | 4.6 ms |
| Burst of 60 at once | 60 | 41 | 19 | 50.8 ms |

### Live server (AWS t4g.small, 2 vCPU, ap-south-1; API only, measured on the server)

`docker-compose exec -T api python -m watchtower.tools.loadtest --url http://127.0.0.1:8000 --mode capacity --seconds 20`
(run through Session Manager; the load generator shares the server's 2 vCPUs, so these are lower bounds)

| Concurrent clients | Requests | Throughput | p50 | p95 | p99 | Errors |
|---|---|---|---|---|---|---|
| 1 | 10,265 | 513 req/s | 1.9 ms | 2.4 ms | 2.8 ms | 0 |
| 5 | 12,719 | 636 req/s | 7.8 ms | 10.0 ms | 12.1 ms | 0 |
| 10 | 12,375 | 618 req/s | 15.8 ms | 20.8 ms | 36.7 ms | 0 |
| 20 | 12,342 | 617 req/s | 32.5 ms | 39.0 ms | 43.3 ms | 0 |

47,701 requests, **0 errors**. Throughput levels off at about 620 req/s from 5 clients up (CPU-bound on
2 vCPUs); latency then grows with the queue, staying under 45 ms at p99 for 20 concurrent clients.
A security analyst's dashboard session makes a few requests per click, so this is far beyond the
needs of a bank's security team.

### Live, through CloudFront (one viewer, from AWS CloudShell in ap-south-1)

`loadtest.py --url https://<distribution>.cloudfront.net --mode viewer`: HTTPS, CloudFront, origin check,
rate limit, API, all in the path a real user takes.

| Phase | Requests | Served | Refused with 429 | p50 | p95 | p99 | Errors |
|---|---|---|---|---|---|---|---|
| Steady 5 req/s for 30 s | 150 | 150 | 0 | 10.6 ms | 15.0 ms | 19.2 ms | 0 |
| Burst of 60 at once | 60 | 42 | 18 | 34.0 ms | 114.5 ms | 118.6 ms | 0 |

A dashboard click is answered end to end in about 11 ms (p50). A single viewer firing 60 requests at once
gets about 40 served and the rest refused with 429, so one client cannot starve the others.

## Security checks on the live deployment

| Check | Result |
|---|---|
| Request to the server's own address, bypassing CloudFront | **no answer** (connection times out: security group admits CloudFront only) |
| Request without the secret origin header | 403 from nginx (tested locally with the same config) |
| Forged `X-Forwarded-For` to dodge the rate limit | ignored: the address CloudFront appends is used |
| API without the token | 401 on every route except `/api/health` |
| SSH / RDP / database ports open | none; administration is through Session Manager |
| Secrets in code, image, user-data or git | none; read from Parameter Store at each start into a root-only file |
