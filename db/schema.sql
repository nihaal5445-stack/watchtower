-- Watchtower schema (PostgreSQL 16)
-- Evidence is append-only: rows are never updated or deleted, so every
-- conclusion can be traced back to exactly what was observed and when.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE tenant (
    id          text PRIMARY KEY,               -- e.g. 'demo-bank'
    name        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Seed scope: root domains and IP blocks the tenant says are theirs.
CREATE TABLE scope_seed (
    id          bigserial PRIMARY KEY,
    tenant_id   text NOT NULL REFERENCES tenant(id),
    kind        text NOT NULL CHECK (kind IN ('domain', 'ip_block', 'org_name', 'legacy_domain')),
    value       text NOT NULL,
    active_checks_allowed boolean NOT NULL DEFAULT false,   -- passive unless explicitly approved
    approved_by text,
    UNIQUE (tenant_id, kind, value)
);

-- Anything observable from outside: hostname, IP, URL, script, certificate.
CREATE TABLE asset (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       text NOT NULL REFERENCES tenant(id),
    kind            text NOT NULL CHECK (kind IN ('hostname', 'ip', 'zone', 'url', 'script', 'certificate', 'api')),
    value           text NOT NULL,
    ownership       text NOT NULL DEFAULT 'candidate'
                    CHECK (ownership IN ('confirmed', 'probable', 'candidate', 'review', 'third_party')),
    ownership_score integer NOT NULL DEFAULT 0,
    environment     text NOT NULL DEFAULT 'unknown'
                    CHECK (environment IN ('production', 'non_production', 'unknown')),
    function_label  text,                        -- e.g. 'login portal', 'loan page' (AI-suggested, rule-checked)
    function_source text CHECK (function_source IN ('rule', 'ai_suggested', 'human')),
    first_seen      timestamptz NOT NULL DEFAULT now(),
    last_seen       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, kind, value)
);

-- Raw observations. Append-only, hash-chained per tenant.
CREATE TABLE evidence (
    id           bigserial PRIMARY KEY,
    tenant_id    text NOT NULL REFERENCES tenant(id),
    asset_id     uuid REFERENCES asset(id),
    source       text NOT NULL,                  -- 'crtsh', 'dns', 'rdap', 'internetdb', 'censys', 'lab', ...
    signal       text NOT NULL,                  -- e.g. 'own_domain', 'cert_san', 'x_jenkins_header'
    payload      jsonb NOT NULL,                 -- exactly what the source returned (trimmed)
    observed_at  timestamptz NOT NULL,
    collected_at timestamptz NOT NULL DEFAULT now(),
    prev_hash    text,
    hash         text NOT NULL                   -- sha256(prev_hash || canonical payload)
);
CREATE INDEX evidence_asset_idx ON evidence (asset_id);

CREATE RULE evidence_no_update AS ON UPDATE TO evidence DO INSTEAD NOTHING;
CREATE RULE evidence_no_delete AS ON DELETE TO evidence DO INSTEAD NOTHING;

-- Software seen on an asset (fingerprint result).
CREATE TABLE software (
    id           bigserial PRIMARY KEY,
    asset_id     uuid NOT NULL REFERENCES asset(id),
    product      text NOT NULL,                  -- normalised, e.g. 'jenkins'
    version      text,                           -- NULL = version not visible
    cpe          text,
    confidence   text NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    evidence_ids bigint[] NOT NULL,
    UNIQUE (asset_id, product)
);

-- Vulnerability facts from public feeds.
CREATE TABLE vulnerability (
    cve_id      text PRIMARY KEY,
    product     text,
    ranges      jsonb NOT NULL DEFAULT '[]',     -- affected ranges per release line
    cvss        numeric(3,1),
    epss        numeric(6,5),
    in_kev      boolean NOT NULL DEFAULT false,
    kev_added   date,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Third parties and typed links between assets and vendors.
CREATE TABLE vendor (
    id          bigserial PRIMARY KEY,
    tenant_id   text NOT NULL REFERENCES tenant(id),
    name        text NOT NULL,
    domain      text,
    UNIQUE (tenant_id, name)
);

CREATE TABLE vendor_link (
    id           bigserial PRIMARY KEY,
    tenant_id    text NOT NULL REFERENCES tenant(id),
    from_asset   uuid NOT NULL REFERENCES asset(id),
    vendor_id    bigint NOT NULL REFERENCES vendor(id),
    to_asset     uuid REFERENCES asset(id),      -- the vendor's own exposed system, if known
    link_type    text NOT NULL CHECK (link_type IN ('script_from', 'cname_to', 'hosted_on', 'mail_via', 'verified_saas', 'build_serves')),
    strength     text NOT NULL CHECK (strength IN ('observed', 'confirmed', 'inferred')),
    evidence_ids bigint[] NOT NULL
);

-- Findings: the unit of work routed to a queue.
CREATE TABLE finding (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    text NOT NULL REFERENCES tenant(id),
    asset_id     uuid NOT NULL REFERENCES asset(id),
    kind         text NOT NULL,                  -- 'kev_vulnerability', 'dangling_dns', 'legacy_domain', ...
    cve_id       text REFERENCES vulnerability(cve_id),
    applicability text CHECK (applicability IN ('affected', 'fixed', 'in_range_patch_unknown', 'version_unknown', 'not_affected')),
    score        integer NOT NULL,
    factors      jsonb NOT NULL,                 -- per-factor level, points and whether it was unknown
    queue        text NOT NULL CHECK (queue IN ('fix', 'verify_and_fix', 'review', 'plan')),
    status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'accepted', 'fixed', 'false_positive')),
    explanation  text,                           -- AI text, only stored after passing the citation verifier
    evidence_ids bigint[] NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX finding_queue_idx ON finding (tenant_id, queue, score DESC);

-- Change events (also published on Redis Streams) for the alerts view.
CREATE TABLE change_event (
    id          bigserial PRIMARY KEY,
    tenant_id   text NOT NULL REFERENCES tenant(id),
    kind        text NOT NULL,                   -- 'new_asset', 'new_cert', 'script_changed', 'kev_match', ...
    asset_id    uuid REFERENCES asset(id),
    detail      jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Analyst feedback: tunes thresholds only, never rewrites evidence.
CREATE TABLE feedback (
    id          bigserial PRIMARY KEY,
    finding_id  uuid REFERENCES finding(id),
    asset_id    uuid REFERENCES asset(id),
    verdict     text NOT NULL CHECK (verdict IN ('correct', 'wrong_owner', 'false_positive', 'wrong_function')),
    note        text,
    created_at  timestamptz NOT NULL DEFAULT now()
);
