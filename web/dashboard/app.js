// Watchtower dashboard. No framework, no build step.
// Every string that came from a scan (page titles, certificate names, registry text) can be
// attacker-written, so nothing from the API is ever inserted as HTML: el() only sets textContent.
"use strict";

const FACTORS = [
  ["exposure", "Exposure", 20], ["exploitation", "Exploitation", 25], ["severity", "Severity", 15],
  ["importance", "Importance", 20], ["data_impact", "Data impact", 20],
];
const QUEUES = [["fix", "Fix"], ["verify_and_fix", "Verify & fix"], ["review", "Review"], ["plan", "Plan"]];
const QNAME = Object.fromEntries(QUEUES);

const state = { token: sessionStorage.getItem("wt-token") || "", config: null, scans: [], scanId: null,
                snap: null, detail: null, view: "overview", filters: {}, poll: null };

// ---------- tiny DOM helper (text only) ----------
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return n;
}
function svg(tag, attrs, ...kids) {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) n.setAttribute(k, String(v));
  for (const k of kids.flat(Infinity)) if (k !== null && k !== undefined) n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return n;
}
const $ = (id) => document.getElementById(id);
const pct = (x) => `${Math.round(x * 100)}%`;
const host = (key) => (key || "").replace(/^(host|ip|zone):/, "");
const when = (iso) => iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "";

// ---------- API ----------
async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const r = await fetch(path, { ...opts, headers });
  if (r.status === 401) { await askToken(); return api(path, opts); }
  const body = r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error(body?.detail || `${r.status} ${r.statusText}`);
  return body;
}

function askToken() {
  return new Promise((resolve) => {
    const dlg = $("tokenDlg");
    $("tokenForm").onsubmit = () => {
      state.token = $("tokenInput").value.trim();
      sessionStorage.setItem("wt-token", state.token);
      resolve();
    };
    if (!dlg.open) dlg.showModal();
  });
}

function banner(msg, isError = false) {
  const b = $("banner");
  b.hidden = !msg;
  b.className = "banner" + (isError ? " error" : "");
  b.textContent = msg || "";
}

// ---------- shared pieces ----------
function queueTag(q) { return el("span", { class: `q q-${q}` }, QNAME[q] || q); }

function strip(f, big = false) {
  const s = el("div", { class: "strip" + (big ? " big" : ""), role: "img",
    "aria-label": `Score ${f.score} of 100: ` + FACTORS.map(([k, n]) => `${n} ${f.factors[k]?.points ?? 0}`).join(", ") });
  for (const [k, name, max] of FACTORS) {
    const fac = f.factors[k];
    if (!fac) continue;
    const seg = el("i", { class: `f-${k}` + (fac.unknown ? " unknown" : "") });
    seg.style.width = `${fac.points}%`;             // the strip is 100 points wide
    seg.dataset.tip = `${name}: ${fac.points} of ${max} points (level ${fac.level}${fac.unknown ? ", unknown" : ""}). ${fac.why}`;
    s.append(seg);
  }
  return s;
}

function factorKey() {
  return el("p", { class: "factorkey" },
    FACTORS.map(([k, n, max]) => el("span", {}, el("i", { class: `f-${k}` }), `${n} (${max})`)),
    el("span", {}, "Hatched: factor unknown, counted at level 2"));
}

// fix tracking: what someone decided about a finding, checked by every later scan
const TRIAGE = {
  open: "Open", fixed_pending: "Marked fixed", fix_not_holding: "Fix didn't hold", accepted: "Risk accepted",
  acceptance_expired: "Acceptance expired", false_positive: "False positive",
};
const NEEDS_ACTION = new Set(["open", "fix_not_holding", "acceptance_expired"]);
const needsAction = (f) => NEEDS_ACTION.has(f.triage?.state || "open");
function triageTag(f) {
  const t = f.triage || { state: "open" };
  const tip = t.state === "fixed_pending" ? "The next scan checks whether it is really gone"
    : t.state === "fix_not_holding" ? `Marked fixed ${when(t.at)}, but a later scan still sees it`
    : t.state === "accepted" ? `Accepted until ${t.until}${t.note ? ": " + t.note : ""}`
    : t.state === "acceptance_expired" ? `Acceptance ran out on ${t.until}` : t.note || null;
  return el("span", { class: `tri tri-${t.state}`, "data-tip": tip }, TRIAGE[t.state] || t.state);
}

function ownership(a) { return el("span", { class: `own-${a.ownership}` }, a.ownership); }

function assetNotes(a) {
  const out = [];
  for (const s of a.software || []) if (s.source !== "port") out.push(el("span", { class: "pill" }, `${s.product}${s.version ? " " + s.version : ""}`));
  for (const e of a.exposures || []) out.push(el("span", { class: "pill warn" }, e.kind.replaceAll("_", " ")));
  for (const f of a.flags || []) out.push(el("span", { class: "pill" }, f.replaceAll("_", " ")));
  if (a.network) out.push(el("span", { class: "muted" }, ` hosted on ${a.network}`));
  if (a.operator) out.push(el("span", {}, ` operated by ${a.operator}`));
  if (a.function_suggestion) out.push(el("span", { class: "muted" }, ` · ${a.function_suggestion}`));
  return out;
}

function table(cols, rows, onRow) {
  const t = el("table", {},
    el("thead", {}, el("tr", {}, cols.map((c) => el("th", { scope: "col" }, c[0])))),
    el("tbody", {}, rows.map((r) => {
      const tr = el("tr", onRow ? { class: "clickable", tabindex: 0, onclick: () => onRow(r),
        onkeydown: (e) => { if (e.key === "Enter") onRow(r); } } : {},
        cols.map((c) => el("td", { class: c[2] || null }, c[1](r))));
      return tr;
    })));
  return rows.length ? el("div", { class: "tablewrap" }, t) : el("p", { class: "empty" }, "Nothing here for this scan.");
}

const TLS_LABEL = { ready: "Ready", stopgap: "Stopgap", not_ready: "Not ready", unknown: "Unknown" };
function tlsPanel(t) {
  if (!t) return null;
  const head = el("h2", {}, "Post-quantum readiness (TLS)");
  const lede = el("p", { class: "muted" },
    "Graded against CERT-In advisory CIAD-2026-0063: TLS 1.3 with hybrid post-quantum key exchange is ready; P-384 is the interim. ",
    "A handshake is an active check, so it runs only inside the approved scope.");
  if (!t.hosts.length) return el("section", { class: "panel" }, head, lede,
    el("p", { class: "empty" }, t.skipped_scope ? `Not checked: ${t.skipped_scope} owned hosts are outside the active-check scope.` : "No owned host answered on port 443."));
  const order = { not_ready: 0, unknown: 1, stopgap: 2, ready: 3 };
  const rows = [...t.hosts].sort((a, b) => order[a.status] - order[b.status] || a.host.localeCompare(b.host));
  const yn = (v) => v === true ? "yes" : v === false ? "no" : "not tested";
  return el("section", { class: "panel" }, head, lede,
    el("ul", { class: "counts" }, ["ready", "stopgap", "not_ready"].map((k) => el("li", {}, el("b", {}, t.by_status[k] || 0), TLS_LABEL[k].toLowerCase()))),
    table([
      ["Host", (h) => el("span", { class: "code nowrap" }, h.host)],
      ["Grade", (h) => el("span", { class: `tls tls-${h.status}` }, TLS_LABEL[h.status])],
      ["Protocol", (h) => h.version || "-"],
      ["Hybrid PQ", (h) => yn(h.pq_hybrid)],
      ["P-384", (h) => yn(h.p384)],
      ["Certificate", (h) => el("span", { class: "nowrap" }, h.cert_key || "-")],
      ["Why", (h) => el("div", {}, h.why, h.notes.length ? el("div", { class: "muted" }, h.notes.join("; ")) : null)],
    ], rows));
}

// ---------- views ----------
const VIEWS = {
  overview() {
    const s = state.snap, sum = s.summary, m = s.meta;
    const own = sum.ownership || {};
    const act = s.findings.filter(needsAction);
    const fixNow = act.filter((f) => f.queue === "fix");
    const exploited = act.filter((f) => f.cve && f.factors.exploitation?.level === 4);
    const qbar = el("div", { class: "queuebar", role: "img",
      "aria-label": QUEUES.map(([q, n]) => `${n}: ${sum.queues[q] || 0}`).join(", ") });
    for (const [q, n] of QUEUES) {
      const c = sum.queues[q] || 0;
      if (!c) continue;
      const seg = el("span", { class: `q-${q}` });
      seg.style.flex = String(c);
      seg.style.background = `var(--q-${q})`;
      seg.dataset.tip = `${n}: ${c} finding${c === 1 ? "" : "s"}`;
      qbar.append(seg);
    }
    const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
    const headline = fixNow.length
      ? [plural(fixNow.length, "issue needs", "issues need"), " fixing now",
         exploited.length ? [", including ", el("b", {}, `${exploited.length} ${exploited.length === 1 ? "flaw" : "flaws"}`), " attackers already exploit."] : "."]
      : act.length ? [plural(act.length, "issue is", "issues are"), " open; none needs fixing today."]
      : ["Nothing needs action right now."];
    const tri = s.triage || { needs_action: act.length, verified_fixed: [], by_state: {} };
    const sch = (state.schedules || []).find((x) => x.tenant === m.tenant);
    const top = act.slice(0, 6);
    return el("div", {},
      el("div", { class: "headline" },
        el("p", { class: "eyebrow" }, `${m.mode === "passive" ? "Passive scan" : "Lab scan"} of ${m.name}, ${when(m.finished)}${m.lab_drift ? " (lab world a week later)" : ""}`),
        el("h1", {}, headline),
        el("p", {}, `Across ${m.domains.join(", ")}: ${own.confirmed || 0} systems proven to be the bank's, ${sum.vendors} vendors whose code or services reach them, and ${sum.lookalikes} lookalike domains. Every finding below links to the evidence behind it.`)),
      el("div", { class: "grid2" },
        el("div", { class: "stack" },
          el("section", { class: "panel" },
            el("h2", {}, "Fix these first"),
            factorKey(),
            top.length ? table([["Score", (f) => f.score, "score"], ["What", (f) => el("div", {}, el("div", {}, f.title), el("div", { class: "muted" }, host(f.asset_key)))],
                   ["Why this score", (f) => strip(f)], ["Queue", (f) => queueTag(f.queue)]], top, openFinding)
              : el("p", { class: "empty" }, "Every finding has a decision recorded."),
            el("p", { class: "more" }, el("a", { href: "#findings" }, `All ${sum.findings} findings`),
              tri.needs_action < sum.findings ? el("span", { class: "muted" }, `, ${sum.findings - tri.needs_action} already decided`) : null)),
          el("section", { class: "panel quiet" },
            el("h2", {}, "What we couldn't see"),
            el("p", { class: "muted" }, "Blind spots of this run. A clean result only means something next to this list."),
            s.gaps.length ? el("ul", { class: "gaps" }, s.gaps.map((g) => el("li", {}, g))) : el("p", {}, "No gaps recorded."))),
        el("div", { class: "stack" },
          el("section", { class: "panel quiet" },
            el("h2", {}, "Monitoring"),
            el("ul", { class: "counts" },
              el("li", { class: tri.needs_action ? "urgent" : null }, el("b", {}, tri.needs_action), "need action"),
              el("li", { class: "good" }, el("b", {}, tri.verified_fixed.length), "fixes verified"),
              el("li", {}, el("b", {}, tri.by_state.fix_not_holding || 0), "fixes didn't hold")),
            el("p", { class: "more muted" }, sch ? (sch.paused ? `Rescans every ${sch.every_hours} h are paused: ${sch.paused}.`
              : `Rescanned every ${sch.every_hours} h. Next ${when(sch.next_due)}.`) : "Rescans run on demand.",
              " ", el("a", { href: "#tracking" }, "Fix tracking"))),
          el("section", { class: "panel quiet" },
            el("h2", {}, `${sum.findings} findings by queue`),
            qbar,
            el("div", { class: "queuelegend" }, QUEUES.map(([q, n]) => el("span", { class: `q q-${q}` }, `${n} ${sum.queues[q] || 0}`)))),
          el("section", { class: "panel quiet" },
            el("h2", {}, "Attack surface"),
            el("ul", { class: "counts" },
              el("li", {}, el("b", {}, own.confirmed || 0), "confirmed"),
              el("li", {}, el("b", {}, own.probable || 0), "probable"),
              el("li", {}, el("b", {}, (own.candidate || 0) + (own.review || 0)), "to review"),
              el("li", {}, el("b", {}, sum.non_production), "test systems"),
              el("li", {}, el("b", {}, sum.vendors), "vendors"),
              el("li", {}, el("b", {}, sum.lookalikes), "lookalikes"))),
          el("section", { class: "panel quiet" },
            el("h2", {}, "Why you can trust this"),
            el("dl", { class: "kv" },
              el("dt", {}, "Evidence"), el("dd", {}, `${s.evidence.count} records, hash chain ${s.evidence.chain_intact ? "intact" : "BROKEN at " + s.evidence.broken_at}`),
              el("dt", {}, "Explanations"), el("dd", {}, s.ai ? `${s.ai.explained_ai} by AI (checked), ${s.ai.explained_template} template` : "off"),
              el("dt", {}, "Blocked"), el("dd", {}, s.ai ? `${s.ai.sentences_rejected} unsupported sentences, ${s.ai.compromised_blocked} injected answers` : "-"),
              el("dt", {}, "Active checks"), el("dd", {}, m.active_scope === "none" ? "none (passive only)" : m.active_scope),
              s.evaluation ? [el("dt", {}, "Lab accuracy"), el("dd", {}, `${pct(s.evaluation.attribution_precision)} precision, ${s.evaluation.findings[0]} of ${s.evaluation.findings[1]} findings as expected · `, el("a", { href: "#accuracy" }, "details"))] : null,
              el("dt", {}, "Run time"), el("dd", {}, m.duration_s != null ? `${m.duration_s} s` : "-"))))));
  },

  regulatory() {
    const s = state.snap, c = s.compliance;
    if (!c) return el("div", { class: "stack" }, el("h1", {}, "Regulatory view"),
      el("p", { class: "empty" }, "No compliance profile is set for this tenant, so findings carry no regulatory tags."));
    const byId = Object.fromEntries(s.findings.map((f) => [f.id, f]));
    const chip = (id) => el("button", { type: "button", class: `chip q q-${byId[id].queue}`, "data-tip": `${byId[id].title} (${host(byId[id].asset_key)})`,
      onclick: () => openFinding(byId[id]) }, id);
    const rows = c.controls.filter((r) => r.type === "control"), checks = c.controls.filter((r) => r.type !== "control");
    const ref = (r) => el("div", {}, el("div", {}, r.number), el("div", { class: "muted" }, r.where, " · ",
      el("a", { href: r.url, target: "_blank", rel: "noopener noreferrer" }, "source")));
    const topic = (r) => el("div", {}, el("div", {}, el("b", {}, r.topic)), el("div", { class: "muted" }, r.asks));
    return el("div", { class: "stack" },
      el("h1", {}, "Regulatory view"),
      el("p", { class: "muted" }, `Profile ${c.profile}. Each finding is filed against the requirement it is evidence for. ${c.note}`),
      el("section", { class: "panel" },
        el("h2", {}, `${rows.length} requirements with open findings`),
        table([["Requirement", topic], ["Reference", ref], ["Findings", (r) => el("div", { class: "chips" }, r.findings.map(chip))]], rows)),
      checks.length ? el("section", { class: "panel" },
        el("h2", {}, "Reporting checks"),
        el("p", { class: "muted" }, "These apply only if a person confirms the finding is a live incident. Watchtower does not decide that."),
        table([["Obligation", topic], ["Reference", ref], ["Findings", (r) => el("div", { class: "chips" }, r.findings.map(chip))]], checks)) : null,
      tlsPanel(s.tls),
      Object.keys(c.checks || {}).length ? el("section", { class: "panel" },
        el("h2", {}, "Domain checks (DNS only)"),
        el("dl", { class: "kv" }, Object.entries(c.checks).flatMap(([k, v]) =>
          [el("dt", { class: "code" }, k.startsWith("*.") ? k : `DMARC ${k}`), el("dd", {}, v)]))) : null,
      el("section", { class: "panel" },
        el("h2", {}, "Documents"),
        el("ul", { class: "gaps" }, c.documents.map((d) => el("li", {}, `${d.title}, ${d.number} (${d.date}) · `,
          el("a", { href: d.url, target: "_blank", rel: "noopener noreferrer" }, "source"))))));
  },

  findings() {
    const s = state.snap, q = state.filters.queue || "", act = state.filters.act !== false;
    const pool = act ? s.findings.filter(needsAction) : s.findings;
    const rows = pool.filter((f) => !q || f.queue === q);
    const count = (k) => pool.filter((f) => f.queue === k).length;
    const chips = [["", "All"], ...QUEUES].map(([k, n]) => el("button", { type: "button", class: "chip", "aria-pressed": q === k,
      onclick: () => { state.filters.queue = k; render(); } }, k ? `${n} (${count(k)})` : `All (${pool.length})`));
    const toggle = el("label", { class: "check" }, el("input", { type: "checkbox", checked: act,
      onchange: (e) => { state.filters.act = e.target.checked; render(); } }), " Needs action only");
    return el("div", { class: "stack" },
      el("h1", {}, "Findings"),
      el("p", { class: "muted" }, "Sorted by queue, then score. Click a finding to see how its score was built and the evidence behind it."),
      el("div", { class: "filters" }, chips, toggle),
      factorKey(),
      el("section", { class: "panel" }, table([
        ["Score", (f) => f.score, "score"],
        ["Finding", (f) => el("div", {}, el("div", {}, f.title), el("div", { class: "muted" }, host(f.asset_key)))],
        ["Why this score", (f) => strip(f)],
        ["Queue", (f) => queueTag(f.queue)],
        ["Decision", (f) => (f.triage?.state || "open") === "open" ? "" : triageTag(f)],
        ["Status", (f) => [f.applicability ? f.applicability.replaceAll("_", " ") : "", f.unknowns.length ? el("div", { class: "muted" }, "unknown: " + f.unknowns.join(", ")) : null]],
      ], rows, openFinding)));
  },

  inventory() {
    const s = state.snap, F = state.filters;
    let rows = s.assets;
    if (F.own) rows = rows.filter((a) => a.ownership === F.own);
    if (F.kind) rows = rows.filter((a) => a.kind === F.kind);
    if (F.env) rows = rows.filter((a) => a.environment === F.env);
    if (F.q) rows = rows.filter((a) => a.value.includes(F.q.toLowerCase()));
    const sel = (key, label, opts) => el("select", { "aria-label": label, onchange: (e) => { F[key] = e.target.value; render(); } },
      opts.map(([v, n]) => el("option", { value: v, selected: (F[key] || "") === v }, n)));
    const search = el("input", { type: "search", placeholder: "Filter by name", value: F.q || "", "aria-label": "Filter by name" });
    search.addEventListener("input", (e) => { F.q = e.target.value; clearTimeout(state.qt); state.qt = setTimeout(() => { render(); const i = document.querySelector("#view input[type=search]"); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 200); });
    return el("div", { class: "stack" },
      el("h1", {}, "Inventory"),
      el("p", { class: "muted" }, `${rows.length} of ${s.assets.length} assets. Ownership is decided by scored evidence: confirmed needs 80 points and one strong signal.`),
      el("div", { class: "filters" },
        sel("own", "Ownership", [["", "Any ownership"], ["confirmed", "Confirmed"], ["probable", "Probable"], ["candidate", "Candidate"], ["review", "Review"]]),
        sel("kind", "Kind", [["", "Hosts and IPs"], ["hostname", "Hosts"], ["ip", "IPs"]]),
        sel("env", "Environment", [["", "Any environment"], ["production", "Production"], ["non_production", "Test / non-production"], ["unknown", "Unknown"]]),
        search),
      el("section", { class: "panel" }, table([
        ["Asset", (a) => el("span", { class: "code" }, a.value)],
        ["Ownership", (a) => [ownership(a), el("div", { class: "muted num" }, `${a.score} pts: ${a.signals.join(", ")}`)]],
        ["Env", (a) => a.environment === "non_production" ? el("span", { class: "pill warn" }, "test") : a.environment === "production" ? el("span", { class: "pill prod" }, "prod") : "-"],
        ["Function", (a) => a.function],
        ["Notes", (a) => assetNotes(a)],
      ], rows)));
  },

  vendors() {
    const s = state.snap;
    if (!s.vendors.length) return el("div", {}, el("h1", {}, "Vendors"), el("p", { class: "empty" }, "No third parties found in this scan."));
    return el("div", { class: "stack" },
      el("h1", {}, "Vendors"),
      el("p", { class: "muted" }, "Third parties the organisation depends on, found passively. Vendor systems are mapped but never probed."),
      el("section", { class: "panel" }, el("h2", {}, "How the bank reaches its vendors"), vendorGraph(s)),
      el("div", { class: "vendors" }, s.vendors.map((v) => {
        const links = s.vendor_links.filter((l) => l.vendor === v.name);
        const systems = s.vendor_systems.filter((a) => a.vendor === v.name && a.kind === "hostname");
        return el("section", { class: "panel vendor" },
          el("h3", {}, v.name),
          el("div", { class: "muted" }, `${v.category}${v.platform ? ", platform" : ""} · found via ${v.found_via.join(", ")}`),
          el("ul", { class: "links" }, links.map((l) => el("li", { class: l.strength === "inferred" ? "inferred" : null },
            el("b", {}, l.type.replaceAll("_", " ")), `: ${l.detail}`))),
          systems.length ? el("p", { class: "muted" }, "Systems: ", systems.map((a) => `${a.value}${a.software.length ? " (" + a.software.map((x) => x.product + (x.version ? " " + x.version : "")).join(", ") + ")" : ""}`).join("; ")) : null);
      })));
  },

  brand() {
    const s = state.snap;
    return el("div", { class: "stack" },
      el("h1", {}, "Lookalikes and zones"),
      el("section", { class: "panel" },
        el("h2", {}, "Lookalike domains"),
        el("p", { class: "muted" }, "Never attributed to the organisation and never probed. Triage is by rules: phishing, parked, unrelated or suspicious."),
        table([["Domain", (a) => el("span", { class: "code" }, a.value)], ["Triage", (a) => a.function], ["Why", (a) => a.function_why]], s.lookalikes)),
      el("section", { class: "panel", },
        el("h2", {}, "Wildcard zones"),
        el("p", { class: "muted" }, "A wildcard certificate hides the host names under it. We keep the zone as inventory and flag test zones."),
        table([["Zone", (a) => el("span", { class: "code" }, "*." + a.value)], ["Env", (a) => a.environment === "non_production" ? el("span", { class: "pill warn" }, "test") : a.environment],
               ["Flags", (a) => (a.flags || []).map((f) => el("span", { class: "pill" }, f.replaceAll("_", " ")))]], s.zones.slice(0, 400))));
  },

  evidence() {
    const s = state.snap, F = state.filters;
    const recs = s.evidence.records || [];
    const rows = F.ev ? recs.filter((r) => (r.asset_key || "").includes(F.ev) || r.subject.includes(F.ev)) : recs;
    const search = el("input", { type: "search", placeholder: "Filter by asset or subject", value: F.ev || "", "aria-label": "Filter evidence" });
    search.addEventListener("change", (e) => { F.ev = e.target.value.trim(); render(); });
    return el("div", { class: "stack" },
      el("h1", {}, "Evidence"),
      el("p", {}, `${s.evidence.count} records. Each one carries the hash of the one before it, so changing any record breaks every hash after it. `,
        el("b", {}, s.evidence.chain_intact ? "Chain intact." : `Chain broken at record ${s.evidence.broken_at}.`)),
      el("div", { class: "filters" }, search),
      el("section", { class: "panel" }, table([
        ["#", (r) => r.id, "num"], ["Source", (r) => r.source], ["Signal", (r) => r.signal],
        ["Subject", (r) => el("span", { class: "code" }, r.subject)], ["Observed", (r) => when(r.observed_at)],
        ["Hash", (r) => el("span", { class: "code", title: r.hash }, r.hash.slice(0, 12))],
      ], rows.slice(0, 500))),
      rows.length > 500 ? el("p", { class: "muted" }, `Showing 500 of ${rows.length}. Export the snapshot for the full set.`) : null);
  },

  tracking() {
    const s = state.snap, t = s.triage || { by_state: {}, verified_fixed: [] }, m = s.meta;
    const decided = state.decisions || [];
    const sch = state.schedules || [];
    const byKey = Object.fromEntries(s.findings.map((f) => [f.key, f]));
    const stateCount = (k) => t.by_state[k] || 0;
    return el("div", { class: "stack" },
      el("h1", {}, "Fix tracking"),
      el("p", { class: "muted" }, "A decision belongs to the asset and the issue, not to one scan, so it carries over. Scans never change a decision; they check it. A fix counts as verified only when a later scan no longer sees the issue."),
      el("div", { class: "grid2" },
        el("section", { class: "panel" },
          el("h2", {}, "In this scan"),
          el("dl", { class: "kv" }, ["open", "fix_not_holding", "acceptance_expired", "fixed_pending", "accepted", "false_positive"]
            .flatMap((k) => [el("dt", {}, triageTag({ triage: { state: k } })), el("dd", { class: "num" }, stateCount(k))]))),
        el("section", { class: "panel" },
          el("h2", {}, "Rescans"),
          sch.length ? table([["Tenant", (x) => x.name], ["Every", (x) => `${x.every_hours} h`, "num"],
            ["Last", (x) => x.last_run ? when(x.last_run) : "never"],
            ["Next", (x) => x.paused ? el("span", { class: "muted" }, `paused: ${x.paused}`) : when(x.next_due)]], sch)
            : el("p", { class: "empty" }, "No tenant has monitoring.rescan_hours set."),
          m.mode.startsWith("lab") ? el("p", { class: "muted" }, "Lab rescans alternate with the lab world a week later: Grafana taken offline, DMARC enforced on the legacy domain, a new test API left open. ",
            el("button", { type: "button", class: "ghost small", onclick: () => startScan({ tenant: m.tenant, lab: true, lab_drift: !m.lab_drift }) },
              m.lab_drift ? "Rescan the base lab world now" : "Rescan a week later now")) : null)),
      el("section", { class: "panel" },
        el("h2", {}, `Fixes verified by a later scan (${t.verified_fixed.length})`),
        t.verified_fixed.length ? table([["Finding", (v) => el("div", {}, el("div", {}, v.title), el("div", { class: "muted code" }, v.asset))],
          ["Marked fixed", (v) => when(v.marked)], ["Note", (v) => v.note || "-"]], t.verified_fixed)
          : el("p", { class: "empty" }, "None yet. Mark a finding fixed, then rescan: if the issue is gone, it is listed here.")),
      el("section", { class: "panel" },
        el("h2", {}, `All decisions for ${m.name} (${decided.length})`),
        decided.length ? table([
          ["Finding", (r) => el("div", {}, el("div", {}, r.title), el("div", { class: "muted code" }, r.asset))],
          ["Decision", (r) => el("div", {}, byKey[r.key] ? triageTag(byKey[r.key]) : el("span", { class: "tri tri-gone" }, r.status === "fixed" ? "Fixed, not seen" : "Not in this scan"),
            r.until ? el("div", { class: "muted" }, `until ${r.until}`) : null)],
          ["Why", (r) => r.note || "-"], ["Who", (r) => r.by], ["When", (r) => when(r.at)],
          ["History", (r) => r.history.length > 1 ? el("details", {}, el("summary", {}, `${r.history.length} changes`),
            el("ul", { class: "gaps" }, r.history.slice().reverse().map((h) => el("li", {}, `${when(h.at)}: ${TRIAGE[h.status === "fixed" ? "fixed_pending" : h.status] || h.status}${h.note ? " (" + h.note + ")" : ""}, ${h.by}`)))) : "-"],
        ], decided, (r) => byKey[r.key] && openFinding(byKey[r.key])) : el("p", { class: "empty" }, "No decisions yet. Open a finding and record one.")));
  },

  reporting() {
    const r = state.reporting;
    if (!r) return el("div", { class: "stack" }, el("h1", {}, "Reporting"), el("p", { class: "empty" }, "Reporting settings are available for configured tenants, not ad-hoc domain scans."));
    const mode = r.scope.active;
    const modes = [
      ["none", "Passive only", "Certificate logs, DNS, registration records and a public scan index. Nothing is sent to the bank's servers."],
      ["lab-only", "Active checks on lab hosts", "Ordinary requests (one page fetch, one TLS handshake) to the synthetic bank only."],
      ["seed-domains", "Active checks on the bank's own domains", "Needs the bank's written permission. Still no logins, no exploits, no intrusive scans."],
    ];
    const ch = (o) => o.channel === "email" ? `Email to ${o.to}` : o.channel === "chat" ? `Chat ${o.to}` : `Disclosure to ${o.to}`;
    const byAlert = new Map();
    for (const o of r.outbox) { const k = o.alert_id || o.id; if (!byAlert.has(k)) byAlert.set(k, []); byAlert.get(k).push(o); }
    const groups = [...byAlert.values()];
    return el("div", { class: "stack" },
      el("h1", {}, "Reporting"),
      el("p", { class: "muted" }, "What Watchtower is allowed to touch, who hears about a change, and where a real vulnerability is reported."),
      el("div", { class: "grid2" },
        el("section", { class: "panel" },
          el("h2", {}, "Scope of checks"),
          el("ul", { class: "modes" }, modes.map(([k, n, d]) => el("li", { class: k === mode ? "on" : null },
            el("div", {}, el("b", {}, n), k === mode ? el("span", { class: "muted" }, " (current)") : null, el("div", { class: "muted" }, d))))),
          el("p", { class: "more muted" }, `Live scans on this server: ${r.scope.live_scans_allowed ? "allowed" : "off"}. Seeds: ${[...r.scope.domains, ...r.scope.legacy_domains].join(", ")}${r.scope.ip_blocks.length ? ", " + r.scope.ip_blocks.join(", ") : ""}.`)),
        el("div", { class: "stack" },
          el("section", { class: "panel quiet" },
            el("h2", {}, "Responsible disclosure"),
            r.disclosure.contact ? el("dl", { class: "kv" },
              el("dt", {}, "Report to"), el("dd", { class: "code" }, r.disclosure.contact),
              r.disclosure.owner ? [el("dt", {}, "Owner"), el("dd", {}, r.disclosure.owner)] : null,
              r.disclosure.policy ? [el("dt", {}, "Policy"), el("dd", { class: "code" }, r.disclosure.policy)] : null)
              : el("p", {}, "No contact set. Add disclosure.contact to the tenant config."),
            el("p", { class: "more muted" }, "Watchtower drafts the notice from the evidence; a person reviews and sends it. Open any finding and choose Draft a disclosure.")),
          el("section", { class: "panel quiet" },
            el("h2", {}, "Who is told"),
            el("dl", { class: "kv" },
              el("dt", {}, "Email"), el("dd", {}, (r.notifications.email || []).join(", ") || "none"),
              el("dt", {}, "Chat"), el("dd", {}, r.notifications.chat ? `${r.notifications.chat}${r.webhook_configured ? "" : " (simulated: no webhook set)"}` : "none"),
              el("dt", { class: "urg" }, "At once"), el("dd", {}, "an exploited flaw hits the inventory, a fix did not hold, a new must-fix issue"),
              el("dt", {}, "Daily digest"), el("dd", {}, "rescans, verified fixes, resolved issues, new assets"))))),
      el("section", { class: "panel" },
        el("h2", {}, `Outbox (${groups.length})`),
        groups.length ? table([
          ["When", (g) => el("span", { class: "nowrap" }, when(g[0].created))],
          ["", (g) => g[0].urgency === "urgent" ? el("span", { class: "urg" }, "Urgent") : g[0].urgency === "review" ? "Review" : "Digest"],
          ["Message", (g) => el("div", {}, g[0].subject.replace(/^\[Watchtower\] (URGENT: )?/, ""),
            g[0].kind === "disclosure" ? el("details", {}, el("summary", { class: "muted" }, "Show draft"), el("pre", { class: "notice" }, g[0].body)) : null)],
          ["Sent to", (g) => el("div", { class: "chips" }, g.map((o) => el("span", { class: `st st-${o.status}`, "data-tip": `${ch(o)}: ${o.status}${o.status_note ? " (" + o.status_note + ")" : ""}` },
            o.channel === "email" ? o.to.split("@")[0] : o.channel === "chat" ? o.to : "draft")))],
        ], groups) : el("p", { class: "empty" }, "Nothing sent yet. Rescan (Fix tracking, then Rescan a week later) to see urgent alerts routed here.")),
      el("p", { class: "muted" }, "Email is recorded, not sent: this server has no mail relay. Chat is delivered when WATCHTOWER_NOTIFY_WEBHOOK is set, otherwise simulated."));
  },

  alerts() {
    markAlertsSeen();
    const list = state.alerts || [];
    const label = { new_kev: "New exploited flaw", kev_clear: "Exploited flaw, not affected", new_finding: "New finding",
      resolved: "Resolved", new_asset: "New asset", kev_baseline: "KEV watch", kev_error: "KEV watch",
      fix_verified: "Fix verified", reopened: "Back after a fix", rescan: "Scheduled rescan", rescan_skipped: "Rescan skipped" };
    const isLab = state.snap && state.snap.meta.mode.startsWith("lab");
    return el("div", { class: "stack" },
      el("h1", {}, "Alerts"),
      el("p", { class: "muted" }, "Raised when CISA adds a flaw to its known-exploited list (KEV) that matches something in the inventory, and when a new or scheduled scan differs from the last one, including fixes it verified and fixes that did not hold."),
      el("div", { class: "filters" },
        isLab ? el("button", { type: "button", onclick: replayKev }, "Simulate a new KEV entry (lab)") : null,
        state.config && state.config.live_scans_allowed ? el("button", { type: "button", class: "ghost", onclick: pollKev }, "Check CISA KEV now") : null),
      list.length ? el("section", { class: "panel" }, el("ul", { class: "alerts" }, list.map((a) => el("li", { class: `alert k-${a.kind}` },
        el("div", { class: "alert-top" },
          el("span", { class: "alert-kind" }, label[a.kind] || a.kind),
          a.queue ? queueTag(a.queue) : null,
          a.score != null ? el("span", { class: "num muted" }, `score ${a.score}`) : null,
          el("span", { class: "muted" }, when(a.created))),
        el("div", { class: "alert-title" }, a.title),
        a.detail ? el("div", { class: "muted" }, a.detail) : null,
        a.finding_id && a.scan_id ? el("button", { type: "button", class: "ghost small", onclick: () => openFromAlert(a) }, "Open finding") : null))))
        : el("p", { class: "empty" }, isLab ? "No alerts yet. Simulate a new KEV entry to see how fast the inventory is checked." : "No alerts yet."));
  },

  accuracy() {
    const e = state.snap.evaluation;
    if (!e) return el("div", {}, el("h1", {}, "Accuracy"), el("p", { class: "empty" }, "Accuracy is measured on lab scans, where every answer is known. Run a lab scan to see it."));
    const row = (name, value, note) => el("div", { class: "metric" }, el("span", {}, name), el("b", {}, value), note ? el("small", {}, note) : null);
    const frac = ([a, b]) => `${a} of ${b}`;
    return el("div", { class: "stack" },
      el("h1", {}, "Accuracy"),
      el("p", { class: "muted" }, "Measured against the lab's answer key: a synthetic bank with decoys, lookalikes, vendors and a prompt-injection trap."),
      el("div", { class: "grid2" },
        el("section", { class: "panel" },
          row("Attribution precision", pct(e.attribution_precision), "Of the assets we claimed, how many really belong to the bank"),
          row("Attribution recall", pct(e.attribution_recall), "Of the bank's assets, how many we attributed"),
          row("Traps rejected", frac(e.traps), "Look-alike assets correctly not claimed"),
          row("Ownership status", frac(e.status)),
          row("Discovery coverage", pct(e.coverage)),
          row("Findings as expected", frac(e.findings), "Right CVE, right status, right queue, fixed CVEs not raised")),
        el("section", { class: "panel" },
          row("Environment labels", frac(e.environment)),
          row("Function labels", frac(e.function), "Rules only; AI suggestions are never scored"),
          row("Software and version", frac(e.software)),
          row("Exposure precision", pct(e.exposures.precision), `${e.exposures.correct} correct, ${e.exposures.false} false`),
          row("Exposure recall", pct(e.exposures.recall), `${e.exposures.missed} missed`),
          row("Flags", frac(e.flags)))),
      state.snap.ai ? el("section", { class: "panel" },
        el("h2", {}, "What the verifier blocked"),
        state.snap.ai.rejections.length ? el("ul", { class: "gaps" }, state.snap.ai.rejections.map((r) => el("li", {}, r))) : el("p", {}, "Nothing: every AI sentence was backed by evidence.")) : null);
  },
};

// ---------- vendor graph: bank page -> vendor -> vendor system -> deeper vendor system ----------
function vendorGraph(s) {
  const vendorKeys = new Set(s.vendor_systems.map((a) => a.key));
  const sysByKey = Object.fromEntries(s.vendor_systems.map((a) => [a.key, a]));
  const fromBank = s.vendor_links.filter((l) => !vendorKeys.has(l.from));
  const deepLinks = s.vendor_links.filter((l) => vendorKeys.has(l.from));
  const uniq = (xs) => [...new Set(xs)];
  const cols = [
    uniq(fromBank.map((l) => l.from)).sort(),
    uniq(s.vendor_links.map((l) => l.vendor)).sort(),
    uniq(fromBank.filter((l) => l.to).map((l) => l.to)).sort(),
    uniq(deepLinks.filter((l) => l.to).map((l) => l.to)).sort(),
  ];
  // the exploited path: a vendor_path finding names the bank page and the vendor
  const hot = { pages: new Set(), vendors: new Set(), tips: {}, cves: {} };
  for (const f of s.findings.filter((x) => x.kind === "vendor_path")) {
    const v = s.vendors.find((x) => f.title.includes(x.name));
    if (!v) continue;
    hot.pages.add(f.asset_key); hot.vendors.add(v.name);
    hot.tips[v.name] = `${f.title} (score ${f.score}, ${QNAME[f.queue]})`;
    if (f.cve) hot.cves[v.name] = f.cve;
  }
  const W = 1024, colX = [2, 262, 522, 797], nodeW = 215, rowH = 44, nodeH = 30;
  const height = Math.max(...cols.map((c) => c.length)) * rowH + 50;
  const pos = {};
  cols.forEach((c, ci) => {
    const top = (height - c.length * rowH) / 2 + 10;
    c.forEach((k, i) => { pos[ci + "|" + k] = { x: colX[ci], y: top + i * rowH }; });
  });
  const root = svg("svg", { viewBox: `0 0 ${W} ${height}`, class: "vgraph", role: "img",
    "aria-label": `Vendor graph: ${cols[0].length} bank systems, ${cols[1].length} vendors, ${cols[2].length + cols[3].length} vendor systems` });
  ["Bank systems", "Vendors", "Vendor systems", "Behind them"].forEach((t, i) => {
    if (cols[i].length) root.append(svg("text", { x: colX[i], y: 0, class: "vg-head", "dominant-baseline": "hanging" }, t));
  });
  const edges = svg("g", {}), nodes = svg("g", {});
  root.append(edges, nodes);
  const edge = (a, b, l, isHot) => {
    if (!a || !b) return;
    const x1 = a.x + nodeW, y1 = a.y + nodeH / 2, x2 = b.x, y2 = b.y + nodeH / 2, mx = (x1 + x2) / 2;
    const d = `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`;
    const tip = `${l.type.replaceAll("_", " ")} (${l.strength}): ${l.detail}`;
    edges.append(svg("path", { d, class: "vg-edge" + (l.strength === "inferred" ? " inferred" : "") + (isHot ? " hot" : "") }));
    const hit = svg("path", { d, class: "vg-hit" }); hit.dataset.tip = tip; edges.append(hit);
  };
  const seen = new Set();
  for (const l of fromBank) {
    const isHot = hot.pages.has(l.from) && hot.vendors.has(l.vendor);
    const k1 = l.from + ">" + l.vendor;
    if (!seen.has(k1)) { seen.add(k1); edge(pos["0|" + l.from], pos["1|" + l.vendor], l, isHot); }
    if (l.to) edge(pos["1|" + l.vendor], pos["2|" + l.to], l, isHot);
  }
  for (const l of deepLinks) edge(pos["2|" + l.from], pos["3|" + l.to], l, hot.vendors.has(l.vendor));
  const node = (ci, k) => {
    const p = pos[ci + "|" + k];
    const label = ci === 1 ? k : k.replace(/^(host|ip):/, "");
    const sys = sysByKey[k];
    let sw = sys && sys.software.length ? sys.software.map((x) => x.product + (x.version ? " " + x.version : "")).join(", ") : "";
    const isHot = (ci === 0 && hot.pages.has(k)) || (ci === 1 && hot.vendors.has(k)) ||
                  (ci >= 2 && sys && hot.vendors.has(sys.vendor) && (ci === 3 || deepLinks.some((l) => l.from === k)));
    const cve = isHot && ci === 3 && sys ? hot.cves[sys.vendor] : null;
    const g = svg("g", { class: `vg-node c${ci}` + (isHot ? " hot" : ""), transform: `translate(${p.x},${p.y})` });
    g.append(svg("rect", { width: nodeW, height: nodeH, rx: 5 }));
    g.append(svg("text", { x: 10, y: nodeH / 2, "dominant-baseline": "central" }, label.length > 29 ? label.slice(0, 28) + "…" : label));
    if (sw) g.append(svg("text", { x: 10, y: nodeH + 13, class: "vg-sub" }, sw));
    if (cve) g.append(svg("text", { x: 10, y: nodeH + 27, class: "vg-sub" }, `${cve}, known exploited`));
    g.dataset.tip = [label, sw, cve, ci === 1 && hot.tips[k] ? hot.tips[k] : ""].filter(Boolean).join(" · ");
    nodes.append(g);
  };
  cols.forEach((c, ci) => c.forEach((k) => node(ci, k)));
  return el("div", {}, el("div", { class: "vgwrap" }, root),
    el("p", { class: "vg-key muted" },
      el("span", { class: "k-solid" }, "observed link"), el("span", { class: "k-dash" }, "inferred link"),
      hot.vendors.size ? el("span", { class: "k-hot" }, "path to an exploited flaw") : null,
      "Hover a line for the evidence."));
}

// ---------- finding drawer ----------
function renderExplanation(text) {
  // "[F3]" markers cite facts; show them as small tags, everything else as plain text
  const out = [];
  // "[F3]" or "[F1, F7]" cite facts; each id becomes a small tag, everything else stays plain text
  for (const part of (text || "").split(/(\[F\d+(?:,\s*F\d+)*\])/)) {
    if (/^\[F\d+(?:,\s*F\d+)*\]$/.test(part)) {
      for (const id of part.slice(1, -1).split(/,\s*/)) out.push(el("span", { class: "cite", title: "cited fact" }, id));
    } else if (part) out.push(part);
  }
  return out;
}

function regItem(t) {
  return el("li", { class: t.type === "report_check" ? "check" : null },
    el("div", {}, el("b", {}, t.topic), " ", el("span", { class: "muted" }, t.type === "report_check" ? "(only if confirmed as an incident)" : "")),
    el("div", {}, t.asks),
    el("div", { class: "muted" }, `${t.number}, ${t.where} · `,
      el("a", { href: t.url, target: "_blank", rel: "noopener noreferrer" }, "source")));
}

async function openFinding(f) {
  let d;
  try { d = await api(`/api/scans/${state.scanId}/findings/${f.id}`); }
  catch (e) { banner(e.message, true); return; }
  const x = d.finding, a = d.asset;
  const isAI = x.explanation_source === "ai_verified";
  const body = $("drawerBody");
  body.replaceChildren(el("div", {},
    el("h2", {}, x.title),
    el("p", { class: "code" }, host(x.asset_key)),
    el("p", {}, queueTag(x.queue), " ", el("span", { class: "muted" }, x.queue_reason)),
    triageSection(x),
    discloseSection(x),
    el("section", {},
      el("h3", {}, `Score ${x.score} of 100`),
      strip(x, true),
      table([["Factor", (r) => r[1]], ["Level", (r) => `${x.factors[r[0]].level} of 4${x.factors[r[0]].unknown ? " (unknown)" : ""}`, "num"],
             ["Points", (r) => `${x.factors[r[0]].points} / ${r[2]}`, "num"], ["Why", (r) => x.factors[r[0]].why]],
            FACTORS.filter((r) => x.factors[r[0]]))),
    x.explanation ? el("section", {},
      el("h3", {}, "Explanation"),
      el("div", { class: "explain" + (isAI ? " ai" : "") },
        el("span", { class: "badge" + (isAI ? "" : " tpl") }, isAI ? "Written by AI, every sentence checked against the evidence" : "Template (AI answer missing or rejected)"),
        el("p", {}, renderExplanation(x.explanation)))) : null,
    (x.compliance || []).length ? el("section", {},
      el("h3", {}, "Regulatory references"),
      el("ul", { class: "regs" }, x.compliance.map(regItem)),
      el("p", { class: "muted" }, "A mapping for triage, not a legal opinion.")) : null,
    x.why.length ? el("section", {}, el("h3", {}, "Reasoning"), el("ul", { class: "gaps" }, x.why.map((w) => el("li", {}, w)))) : null,
    d.vendor_links.length ? el("section", {}, el("h3", {}, "Vendor links"),
      el("ul", { class: "links" }, d.vendor_links.map((l) => el("li", { class: l.strength === "inferred" ? "inferred" : null }, `${l.type.replaceAll("_", " ")} → ${l.vendor}: ${l.detail}`)))) : null,
    a ? el("section", {}, el("h3", {}, "Asset"),
      el("dl", { class: "kv" },
        el("dt", {}, "Ownership"), el("dd", {}, ownership(a), ` (${a.score} pts: ${a.signals.join(", ") || "none"})`),
        el("dt", {}, "Environment"), el("dd", {}, a.environment),
        el("dt", {}, "Function"), el("dd", {}, a.function, a.function_why ? el("span", { class: "muted" }, ` (${a.function_why})`) : null),
        a.ips.length ? [el("dt", {}, "Addresses"), el("dd", { class: "code" }, a.ips.join(", "))] : null,
        a.http_title ? [el("dt", {}, "Page title"), el("dd", {}, a.http_title, el("div", { class: "muted" }, "Copied from the internet: treated as untrusted data"))] : null,
        el("dt", {}, "Notes"), el("dd", {}, assetNotes(a)))) : null,
    el("section", {}, el("h3", {}, `Evidence (${d.evidence.length})`),
      d.evidence.map((r) => el("details", { class: "ev" },
        el("summary", {}, `#${r.id} ${r.source}: ${r.signal} on ${r.subject}`),
        el("pre", {}, JSON.stringify(r.payload, null, 2)),
        el("div", { class: "muted code" }, `hash ${r.hash.slice(0, 16)}… after ${r.prev_hash.slice(0, 16)}…`))))));
  $("drawer").hidden = false;
  $("scrim").hidden = false;
  state.lastFocus = document.activeElement;
  $("drawerClose").focus();
}

function triageSection(x) {
  const t = x.triage || { state: "open", status: "open" };
  const note = el("textarea", { rows: 2, maxlength: 500, "aria-label": "Why",
    placeholder: "Why. Required to accept a risk or call it a false positive." });
  const until = el("input", { type: "date", "aria-label": "Accepted until (default 90 days)" });
  const send = (status) => async () => {
    try {
      const body = { status, note: note.value.trim() };
      if (status === "accepted" && until.value) body.until = until.value;
      await api(`/api/scans/${state.scanId}/findings/${x.id}/triage`, { method: "POST",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      await refreshSnap();
      openFinding({ id: x.id });
    } catch (e) { banner(e.message, true); }
  };
  const btn = (status, label, ghost = true) => t.status === status && t.state !== "fix_not_holding" ? null
    : el("button", { type: "button", class: ghost ? "ghost small" : "small", onclick: send(status) }, label);
  return el("section", { class: "triage" },
    el("h3", {}, "Decision"),
    el("p", {}, triageTag(x), t.at ? el("span", { class: "muted" }, ` ${t.by}, ${when(t.at)}`) : null),
    t.note ? el("p", { class: "muted" }, t.note) : null,
    t.state === "fix_not_holding" ? el("p", { class: "warn" }, "A scan after the fix still sees this. Check the fix, or record why it stays.") : null,
    note,
    el("div", { class: "row" },
      btn("fixed", t.state === "fix_not_holding" ? "Mark fixed again" : "Mark fixed", false), btn("accepted", "Accept risk"), until, btn("false_positive", "False positive"), btn("open", "Reopen")),
    el("p", { class: "muted" }, "Marked fixed: the next scan checks it. Accepted risks come back after the date (default 90 days)."));
}

function discloseSection(x) {
  const out = el("div", {});
  const go = async () => {
    try {
      const d = await api(`/api/scans/${state.scanId}/findings/${x.id}/disclosure`, { method: "POST" });
      const copy = el("button", { type: "button", class: "ghost small", onclick: async () => {
        try { await navigator.clipboard.writeText(d.body); banner("Draft copied. Review it before sending."); } catch { banner("Select the text to copy it.", true); }
      } }, "Copy draft");
      out.replaceChildren(el("p", { class: "muted" }, `To ${d.to}. Logged in Reporting as a draft.`), el("pre", { class: "notice" }, d.body), copy);
    } catch (e) { banner(e.message, true); }
  };
  out.append(el("button", { type: "button", class: "ghost small", onclick: go }, "Draft a disclosure"));
  return el("section", { class: "disclose" },
    el("h3", {}, "Report it"),
    el("p", { class: "muted" }, "Draft a responsible-disclosure notice from the evidence. Nothing is sent: a person reviews and sends it."),
    out);
}

function closeDrawer() {
  $("drawer").hidden = true;
  $("scrim").hidden = true;
  if (state.lastFocus) state.lastFocus.focus();
}

// ---------- alerts ----------
function lastSeen() { try { return localStorage.getItem("wt-alerts-seen") || ""; } catch { return ""; } }
function markAlertsSeen() {
  const newest = (state.alerts || [])[0];
  try { if (newest) localStorage.setItem("wt-alerts-seen", newest.created); } catch { /* storage off */ }
  updateBadge();
}
function updateBadge() {
  const seen = lastSeen();
  const n = (state.alerts || []).filter((a) => a.created > seen && ["new_kev", "new_finding", "new_asset", "reopened"].includes(a.kind)).length;
  const b = $("alertBadge");
  b.hidden = !n || state.view === "alerts";
  b.textContent = n;
}
async function loadAlerts() {
  try { state.alerts = await api("/api/alerts"); } catch { state.alerts = []; }
  updateBadge();
}
async function replayKev() {
  try {
    const r = await api("/api/alerts/kev-replay", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ cve: "LAB-2026-0001" }) });
    const hit = r.checked.reduce((n, c) => n + c.matches, 0);
    banner(`${r.cve} arrived: inventory checked in ${r.checked.map((c) => c.ms + " ms").join(", ")}, ${hit} affected.`);
    await loadAlerts();
    await refreshSnap();
  } catch (e) { banner(e.message, true); }
}
async function pollKev() {
  try {
    const r = await api("/api/alerts/kev-poll", { method: "POST" });
    banner(r.baseline != null ? `KEV watch started: ${r.baseline} known entries recorded.` : `${r.new.length} new KEV entries checked.`);
    await loadAlerts(); await refreshSnap();
  } catch (e) { banner(e.message, true); }
}
async function loadTracking() {
  try { state.schedules = (await api("/api/schedules")).schedules; } catch { state.schedules = []; }
  try { state.decisions = state.snap ? await api(`/api/triage?tenant=${encodeURIComponent(state.snap.meta.tenant)}`) : []; }
  catch { state.decisions = []; }
  try {
    const t = state.snap?.meta.tenant;
    state.reporting = t && state.config?.tenants.includes(t) ? await api(`/api/tenants/${encodeURIComponent(t)}/reporting`) : null;
  } catch { state.reporting = null; }
}
async function refreshSnap() {
  if (!state.scanId) return;
  state.snap = await api(`/api/scans/${state.scanId}/export`);
  await loadTracking();
  $("scanMeta").textContent = `${state.snap.summary.assets} assets · ${state.snap.findings.length} findings`;
  render();
}
async function openFromAlert(a) {
  if (a.scan_id !== state.scanId) { $("scanPick").value = a.scan_id; await selectScan(a.scan_id); }
  openFinding({ id: a.finding_id });
}

// ---------- scans ----------
async function loadScans(selectId) {
  state.scans = await api("/api/scans");
  const pick = $("scanPick");
  pick.replaceChildren(...state.scans.map((s) => el("option", { value: s.id },
    `${s.meta ? s.meta.name : (s.request.domain || s.request.tenant)} · ${s.status === "done" ? (s.meta?.mode || "") + ", " + when(s.finished) : s.status}`)));
  const done = state.scans.filter((s) => s.status === "done");
  const id = selectId || state.scanId || done[0]?.id || state.scans[0]?.id;
  if (id) { pick.value = id; await selectScan(id); }
  else $("view").replaceChildren(el("p", { class: "empty" }, "No scans yet. Run a lab scan to see the dashboard with the synthetic bank."));
}

async function selectScan(id) {
  state.scanId = id;
  const s = state.scans.find((x) => x.id === id);
  $("exportLink").href = `/api/scans/${id}/export`;
  if (!s || s.status !== "done") { watch(id); return; }
  state.snap = await api(`/api/scans/${id}/export`);
  await loadTracking();
  $("scanMeta").textContent = `${state.snap.summary.assets} assets · ${state.snap.findings.length} findings`
    + (state.snap.meta.lab_drift ? " · lab world a week later" : "") + (state.snap.meta.scheduled ? " · scheduled" : "");
  banner("");
  render();
}

function watch(id) {
  clearInterval(state.poll);
  const tick = async () => {
    const d = await api(`/api/scans/${id}`);
    const last = d.progress.at(-1);
    banner(d.status === "failed" ? `Scan failed: ${d.error}` : `Scan ${d.status}${last ? ` (${last.t}s): ${last.msg}` : ""}`, d.status === "failed");
    if (d.status === "done" || d.status === "failed") {
      clearInterval(state.poll);
      $("runLab").disabled = false;
      if (d.status === "done") { await loadAlerts(); await loadScans(id); }
    }
  };
  state.poll = setInterval(tick, 1000);
  tick();
}

async function startScan(body) {
  try {
    $("runLab").disabled = true;
    const s = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    await loadScans(s.id);
  } catch (e) { $("runLab").disabled = false; banner(e.message, true); }
}

// ---------- routing & render ----------
function render() {
  const view = (location.hash || "#overview").slice(1);
  state.view = VIEWS[view] ? view : "overview";
  document.querySelectorAll(".rail a").forEach((a) => {
    if (a.dataset.view === state.view) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  updateBadge();
  if (!state.snap) return;
  $("navRegulatory").hidden = !state.snap.compliance;
  $("view").replaceChildren(VIEWS[state.view]());
}
async function refreshReporting() { await loadTracking(); if (state.view === "reporting") render(); }

function tooltips() {
  const tip = $("tip");
  document.addEventListener("pointermove", (e) => {
    const t = e.target.closest?.("[data-tip]");
    if (!t) { tip.hidden = true; return; }
    tip.textContent = t.dataset.tip;
    tip.hidden = false;
    const x = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8);
    tip.style.left = `${x}px`;
    tip.style.top = `${e.clientY + 16}px`;
  });
}

async function init() {
  tooltips();
  window.addEventListener("hashchange", () => { closeDrawer(); render(); $("view").focus(); if (state.view === "reporting") refreshReporting(); });
  $("scrim").addEventListener("click", closeDrawer);
  const menu = document.querySelector(".menu");
  document.addEventListener("click", (e) => { if (menu.open && !menu.contains(e.target)) menu.open = false; });
  menu.addEventListener("click", (e) => { if (e.target.closest("a, label.filebtn")) setTimeout(() => { menu.open = false; }, 0); });
  $("drawerClose").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("drawer").hidden) closeDrawer(); });
  $("scanPick").addEventListener("change", (e) => selectScan(e.target.value));
  $("runLab").addEventListener("click", () => startScan({ tenant: "demo-bank", lab: true, real_ai: $("realAi").checked }));
  $("liveForm").addEventListener("submit", (e) => { e.preventDefault(); const d = $("liveDomain").value.trim(); if (d) startScan({ domain: d, max_names: 300 }); });
  $("importFile").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    try {
      const s = await api("/api/scans/import", { method: "POST", headers: { "Content-Type": "application/json" }, body: await file.text() });
      banner(`Imported ${file.name}`);
      await loadScans(s.id);
    } catch (err) { banner(`Import failed: ${err.message}`, true); }
    e.target.value = "";
  });
  $("exportLink").addEventListener("click", async (e) => {
    // the export needs the token header, so download through fetch rather than a plain link
    e.preventDefault();
    if (!state.snap) return;
    const blob = new Blob([JSON.stringify(state.snap)], { type: "application/json" });
    const a = el("a", { href: URL.createObjectURL(blob), download: `watchtower-${state.snap.meta.tenant}-${state.scanId}.json` });
    a.click();
    URL.revokeObjectURL(a.href);
  });
  try {
    state.config = await api("/api/config");
    $("liveForm").hidden = !state.config.live_scans_allowed;
    // real AI only when the server has a model; unticked = the scripted, deliberately gullible test model
    $("realAiWrap").hidden = !state.config.real_ai_available;
    if (state.config.model_id) $("realAiWrap").title = `Explanations from ${state.config.model_id}, each sentence checked by the verifier`;
    await loadAlerts();
    await loadScans();
  } catch (e) { banner(`Could not reach the API: ${e.message}`, true); }
}

init();
