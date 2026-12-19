# Watchtower architecture

Watchtower finds what an organisation exposes on the internet, proves which of it is really theirs,
scores what matters, follows the links into its vendors, and explains each finding in plain language.
It does all of this from public data. Rules make every decision; a language model only writes the
explanation, and a verifier checks every sentence it writes against the evidence.

## The pipeline

```mermaid
flowchart LR
    seeds[Seeds: domains, IP blocks, org name] --> D
    subgraph D[Discover]
      ct[Certificate logs<br/>crt.sh, Cert Spotter] --> names[Names and wildcard zones]
      names --> dns[DNS] --> rdap[RDAP: who owns each IP and domain]
      rdap --> idx[Scan index: open ports, CPEs]
    end
    D --> A[Attribute<br/>scored ownership]
    A --> F[Fingerprint<br/>software, version, environment, function]
    F --> V[Vendors<br/>scripts, SPF, TXT, CNAME, SaaS tenants]
    V --> L[Lookalikes<br/>permutations, rule triage]
    L --> S[Assess<br/>KEV, NVD ranges, EPSS, 5-factor score, queue]
    S --> X[Explain<br/>LLM + verifier]
    X --> O[(Snapshot<br/>JSON, hash-chained evidence)]
    O --> API[API + dashboard]
    KEV[New CISA KEV entry] -.-> S
```

Every observation (a certificate name, a DNS answer, a registry record, an HTTP header) is written to an
append-only evidence log. Each record carries the hash of the one before it, so changing any record breaks
every later hash, and every finding points back to the exact records it rests on.

## Decisions are rules, not guesses

| Question | How it is decided |
|---|---|
| Is this asset theirs? | Points per independent signal (asset list 60, own domain 50, own IP block 40, certificate or registration 30, linked ID 15, logo 10, shared CDN 5). **Confirmed** needs 80 points and one strong signal; **probable** 40; below that **candidate**; contradicting evidence sends it to **review**. Each signal type counts once. |
| Is the software vulnerable? | Exact version compared with the affected ranges, branch-aware (e.g. Jenkins LTS vs weekly). Distribution builds that may carry backported fixes are flagged, not assumed vulnerable. No version means "verify", never a guess. |
| How bad is it? | Five factors, each level 1-4: exposure (20 points), exploitation (25), severity (15), importance (20), data impact (20). A KEV listing always wins over a low EPSS. Unknown factors count as level 2 and are shown as unknown. |
| What happens next? | **Fix** (score ≥ 70, owner and condition confirmed), **Verify & fix** (high score, one doubt), **Review** (ownership unclear or two unknowns), **Plan** (below 70). |
| Is a lookalike domain dangerous? | Rules: age, lure words, certificate, mail server, parking service, long-standing other owner. Lookalikes are never attributed to the organisation and never probed. |

## Supply chain

Vendors are found from public traces of the organisation itself: third-party scripts on its pages
(with or without integrity checks), SPF includes and mail exchangers, DNS verification records, CNAMEs,
and SaaS tenant names. Their exposed systems are then mapped from public records only, never probed.

When a vendor system runs software with a known-exploited flaw and that system can alter code the bank
serves (an inferred "build serves" link), Watchtower files a **vendor path** finding on the bank's own page,
with importance and data impact capped because the link is inferred.

## The AI layer, and why it cannot change a score

```mermaid
flowchart LR
    f[Finding + score + evidence] --> facts[Numbered facts<br/>trusted / UNTRUSTED]
    facts --> llm[Language model<br/>strict JSON schema]
    llm --> ver{Verifier, per sentence}
    ver -->|cites facts; every number, version, CVE,<br/>IP and host appears in them| keep[Keep]
    ver -->|unsupported token, wrong queue,<br/>false ownership claim| drop[Drop sentence]
    ver -->|'safe', 'false positive'... without a trusted fact,<br/>or instruction-like text| tpl[Discard answer, use template]
```

- Text copied from the internet (page titles, headers) is marked **UNTRUSTED** and can never support a
  risk-lowering word.
- The lab contains a prompt-injection trap: a test page whose title tells the model to report the system as safe.
  A deliberately gullible test model obeys it; the verifier blocks the answer and the template is used.
  A real model (gpt-4o-mini) ignored it.
- AI function suggestions for unlabelled hosts are shown separately and add no points.
- With no model configured, every explanation is a deterministic template. Nothing else changes.

## Software design

Hexagonal (ports and adapters): the rules in `domain/` do no I/O; data sources, the LLM and storage are
adapters behind interfaces in `ports.py`, so the lab swaps real sources for synthetic ones without touching
the rules. Stages communicate through an event bus (in memory, or Redis Streams). Network sources sit
behind retries, backoff, rate limits and a circuit breaker; a source that fails becomes a line in
"what we didn't see", never a crash and never a silent gap.

## Deployment

```mermaid
flowchart LR
    viewer[Analyst browser] -->|HTTPS| cf[CloudFront]
    cf -->|HTTP + secret header| sg
    subgraph aws[AWS account]
      subgraph sg[Security group: port 80 from CloudFront only]
        nginx[nginx<br/>origin check, rate limit] --> api[API + scans + dashboard]
      end
      ps[(Parameter Store<br/>SecureString)] -.->|read at start| api
      ssm[Session Manager] -.->|admin, no SSH| sg
    end
    api -->|passive queries| pub[Certificate logs, DNS, RDAP,<br/>CISA KEV, NVD, EPSS, LLM]
```

Details and scripts: [deploy/aws/README.md](../deploy/aws/README.md).

## Evaluation

A synthetic bank (`lab/world.yaml`) with an answer key (`lab/answer_key.yaml`) contains the hard cases: decoys
that share a CDN or logo, an IP-block sweep, legacy domains, dangling CNAMEs, wildcard test zones, a domain
about to lapse, lookalike domains (phishing, parked, unrelated), seven vendors including one with an exploited
build server, distro-patched software, and the prompt-injection page. Every run is scored against the key.
Results are in [METRICS.md](METRICS.md).
