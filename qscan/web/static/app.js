/* QScan dashboard: talks to the local qscan server's /api. */
(function () {
  const { esc, fmt } = Viz;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

  const RISK = {
    "broken": { cls: "critical", icon: "✕", label: "Broken now", sev: 4 },
    "quantum-vulnerable": { cls: "serious", icon: "⚠", label: "Quantum-vulnerable", sev: 3 },
    "weakened": { cls: "warning", icon: "!", label: "Weakened", sev: 2, dark: true },
    "unknown": { cls: "neutral", icon: "?", label: "Review", sev: 1 },
    "pqc-safe": { cls: "good", icon: "✓", label: "PQC-safe", sev: 0 },
  };
  const ORDER = ["broken", "quantum-vulnerable", "weakened", "unknown", "pqc-safe"];
  const chip = (r) => { const x = RISK[r] || RISK.unknown; return `<span class="chip c-${x.cls}"><span class="ico" aria-hidden="true">${x.icon}</span>${x.label}</span>`; };
  const okChip = (ok, yes, no) => ok ? `<span class="chip c-good"><span class="ico">✓</span>${esc(yes)}</span>` : `<span class="chip c-serious"><span class="ico">✕</span>${esc(no)}</span>`;
  const when = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  const day = (iso) => (iso ? String(iso).slice(0, 10) : "–");
  const where = (f) => (f.line ? `${f.location}:${f.line}` : f.location);
  const worst = (fs) => fs.reduce((w, f) => (RISK[f.risk].sev > RISK[w].sev ? f.risk : w), "pqc-safe");

  async function api(path, opts = {}) {
    const res = await fetch(path, { headers: { "content-type": "application/json" }, ...opts });
    if (res.status === 204) return null;
    const body = await res.json().catch(() => null);
    if (!res.ok) throw new Error(body && body.detail ? (Array.isArray(body.detail) ? body.detail.map((d) => d.msg).join("; ") : body.detail) : res.statusText);
    return body;
  }
  function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("show"); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove("show"), 3200); }

  // ---------------------------------------------------------------- theme + tabs
  const root = document.documentElement;
  try { const t = localStorage.getItem("qscan-theme"); if (t) root.dataset.theme = t; } catch {}
  $("#theme").addEventListener("click", () => {
    const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("qscan-theme", root.dataset.theme); } catch {}
  });
  const views = ["overview", "endpoints", "certificates", "code", "inventory", "findings", "history", "new"];
  let current = "overview";
  function show(view) {
    if (!views.includes(view)) view = "overview";
    current = view;
    $$(".tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.view === view)));
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + view));
    $("#scanbar").style.display = view === "new" || view === "history" ? "none" : "";
    if (location.hash !== "#" + view) history.replaceState(null, "", "#" + view);
    render();
  }
  $$(".tabs button").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));
  document.addEventListener("click", (e) => { const g = e.target.closest("[data-goto]"); if (g) { e.preventDefault(); show(g.dataset.goto); } });
  function seg(id, cb) {
    const c = $(id);
    c.addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; $$("button", c).forEach((x) => x.setAttribute("aria-pressed", String(x === b))); cb(); });
    return () => $('button[aria-pressed="true"]', c).dataset.v;
  }

  // ---------------------------------------------------------------- state
  let scans = [];
  let scan = null; // full selected scan
  let poll = null;

  async function loadScans(selectId) {
    scans = await api("/api/scans");
    const pick = $("#scan-pick");
    pick.innerHTML = scans.length ? scans.map((s) => `<option value="${s.id}">${esc(s.name)} · ${esc(when(s.created_at))}${s.status === "done" ? ` · ${s.score ?? "n/a"}/100` : ` · ${s.status}`}</option>`).join("") : "<option>No scans yet</option>";
    const id = selectId || (scan && scans.some((s) => s.id === scan.id) ? scan.id : scans[0] && scans[0].id);
    if (id) { pick.value = id; await loadScan(id); } else { scan = null; render(); }
  }
  async function loadScan(id) {
    scan = await api(`/api/scans/${id}`);
    clearTimeout(poll);
    if (scan.status === "running") poll = setTimeout(async () => { await loadScan(id); if (scan.status !== "running") { await loadScans(id); toast(`Scan finished: ${scan.score ?? "n/a"}/100`); } }, 1500);
    render();
  }
  $("#scan-pick").addEventListener("change", (e) => loadScan(e.target.value));

  function render() {
    const s = scan;
    $("#scan-status").innerHTML = !s ? "" : s.status === "running" ? '<span class="chip c-accent"><span class="ico">⟳</span>Running…</span>'
      : s.status === "failed" ? `<span class="chip c-critical"><span class="ico">✕</span>Failed: ${esc(s.error || "")}</span>`
      : `<span class="hint">${fmt.format(s.total)} findings · ${s.duration_s}s</span>`;
    $("#exports").innerHTML = s && s.status === "done" ? `
      <a class="btn sm" href="/api/scans/${s.id}/cbom">⬇ CBOM (CycloneDX 1.6)</a>
      <a class="btn sm" href="/api/scans/${s.id}/report" target="_blank" rel="noopener">HTML report</a>
      <a class="btn sm" href="/api/scans/${s.id}/findings">JSON</a>` : "";
    const fs = s ? s.findings : [];
    ({ overview, endpoints, certificates, code, inventory, findings: allFindings, history: historyView, new: () => {} })[current](fs);
  }

  // ---------------------------------------------------------------- overview
  function overview(fs) {
    const s = scan;
    if (!s) {
      $("#ov-score").textContent = "–";
      $("#ov-verdict").textContent = "No scans yet";
      $("#ov-sub").innerHTML = 'Start with <a href="#new" data-goto="new">a new scan</a>, for example the "Public sites" preset.';
      ["#ov-tiles", "#ov-risk", "#ov-adoption", "#ov-sources", "#ov-actions"].forEach((x) => ($(x).innerHTML = ""));
      return;
    }
    $("#ov-score").innerHTML = s.score == null ? "–" : `${s.score}<small>/100</small>`;
    $("#ov-meter").style.width = (s.score || 0) + "%";
    $("#ov-verdict").textContent = s.status === "running" ? "Scanning…" : s.verdict || "Readiness score";
    const eps = new Set(fs.filter((f) => f.source === "tls").map((f) => f.location)).size;
    const certs = fs.filter((f) => f.asset_type === "certificate").length;
    const codeN = fs.filter((f) => f.source === "code").length;
    $("#ov-sub").textContent = `${fmt.format(s.total)} findings: ${eps} TLS endpoint${eps === 1 ? "" : "s"}, ${certs} certificate${certs === 1 ? "" : "s"}, ${codeN} code location${codeN === 1 ? "" : "s"}.`;

    $("#ov-tiles").innerHTML = [["Findings", s.total, ""], ...["broken", "quantum-vulnerable", "weakened", "pqc-safe"].map((r) => [RISK[r].label, s.counts[r] || 0, r])]
      .map(([l, v, r]) => `<div class="card tile"><div class="label">${r ? chip(r) : l}</div><div class="value">${fmt.format(v)}</div></div>`).join("");

    Viz.segbar($("#ov-risk"), ORDER.map((r) => ({ label: RISK[r].label, value: s.counts[r] || 0, cls: RISK[r].cls, icon: RISK[r].icon, darkLabel: RISK[r].dark })), { empty: "No findings" });

    const kex = fs.filter((f) => f.usage && f.usage.startsWith("TLS key exchange"));
    const hybrid = kex.filter((f) => /MLKEM/i.test(f.algorithm));
    const certF = fs.filter((f) => f.asset_type === "certificate");
    const pqCert = certF.filter((f) => f.risk === "pqc-safe");
    const codeF = fs.filter((f) => f.source === "code");
    const pqCode = codeF.filter((f) => /ML-?KEM|ML-?DSA|SLH-?DSA|MLKEM/i.test(f.algorithm));
    const meter = (label, a, b, note) => `<div><div class="row"><span>${label}</span><span class="spacer"></span><strong>${a} / ${b}</strong></div>
      <div class="meter mt" style="margin-top:6px"><span style="width:${b ? (100 * a) / b : 0}%"></span></div><div class="hint">${note}</div></div>`;
    $("#ov-adoption").innerHTML =
      meter("TLS endpoints with hybrid ML-KEM key exchange", hybrid.length, kex.length, "protects recorded traffic against harvest-now-decrypt-later") +
      meter("Certificates signed with ML-DSA / SLH-DSA", pqCert.length, certF.length, "no public WebPKI CA issues these yet; private PKI can") +
      meter("Code locations already using PQC primitives", pqCode.length, codeF.length, "ML-KEM / ML-DSA usage detected in source");

    const src = [["TLS endpoints", s.by_source.tls], ["Certificates", s.by_source.certificate], ["Source code", s.by_source.code]];
    Viz.hbar($("#ov-sources"), src.map(([l, v]) => ({ label: l, value: v || 0 })), { labelWidth: 100 });

    const groups = {};
    fs.filter((f) => f.risk !== "pqc-safe").forEach((f) => {
      const g = (groups[f.recommendation] ||= { rec: f.recommendation, items: [], algs: new Set() });
      g.items.push(f); g.algs.add(f.algorithm);
    });
    const top = Object.values(groups).map((g) => ({ ...g, risk: worst(g.items) })).sort((a, b) => RISK[b.risk].sev - RISK[a.risk].sev || b.items.length - a.items.length).slice(0, 6);
    $("#ov-actions").innerHTML = top.length ? top.map((g) => `<div><div class="row">${chip(g.risk)}<span class="hint">${g.items.length} finding${g.items.length === 1 ? "" : "s"} · ${esc([...g.algs].slice(0, 4).join(", "))}${g.algs.size > 4 ? "…" : ""}</span></div><div style="margin-top:4px">${esc(g.rec)}</div></div>`).join('<hr style="border:0;border-top:1px solid var(--grid);margin:0">')
      : '<div class="empty-state">Nothing to fix: everything found is PQC-safe.</div>';
  }

  // ---------------------------------------------------------------- endpoints
  function endpoints(fs) {
    const by = {};
    fs.filter((f) => f.source === "tls").forEach((f) => (by[f.location] ||= []).push(f));
    const rows = Object.entries(by).map(([loc, list]) => {
      const proto = list.find((f) => f.usage === "protocol versions");
      const kex = list.find((f) => f.usage && f.usage.startsWith("TLS key exchange"));
      const cert = list.find((f) => f.asset_type === "certificate");
      const cipher = list.find((f) => f.usage === "TLS bulk encryption");
      const versions = proto && proto.extra && proto.extra.versions ? Object.entries(proto.extra.versions).filter(([, ok]) => ok).map(([v]) => v.replace("TLS-", "")) : [];
      const legacy = versions.filter((v) => v === "1.0" || v === "1.1");
      const hybrid = kex && /MLKEM/i.test(kex.algorithm);
      if (!proto && !kex) return `<tr><td><code>${esc(loc)}</code></td><td colspan="4">${esc(list[0].detail)}</td><td>${chip(worst(list))}</td></tr>`;
      return `<tr>
        <td><code>${esc(loc)}</code></td>
        <td>${kex ? okChip(hybrid, kex.algorithm, "Classical only") : "–"}<span class="sub">${kex && !hybrid ? esc(kex.algorithm) : ""}</span></td>
        <td>${cert ? `<strong>${esc(cert.algorithm)}</strong><span class="sub">${esc((cert.extra && cert.extra.signature_algorithm) || "")} ${cert.extra && cert.extra.not_after ? "· expires " + day(cert.extra.not_after) : ""}</span>` : "–"}</td>
        <td>${versions.length ? versions.map((v) => `<span class="pill">${v}</span>`).join(" ") : "–"}${legacy.length ? `<span class="sub">⚠ legacy ${legacy.join(", ")} enabled</span>` : ""}</td>
        <td>${cipher ? esc(cipher.algorithm) : "–"}</td>
        <td>${chip(worst(list))}</td></tr>`;
    });
    $("#ep-rows").innerHTML = rows.join("") || '<tr><td colspan="6" class="empty-state">No TLS endpoints in this scan.</td></tr>';
  }

  // ---------------------------------------------------------------- certificates
  function certificates(fs) {
    const rows = fs.filter((f) => f.asset_type === "certificate").map((f) => {
      const x = f.extra || {};
      const left = x.not_after ? Math.floor((new Date(x.not_after) - Date.now()) / 86400000) : null;
      const flags = [x.expired && "expired", x.self_signed && "self-signed", x.is_ca && "CA"].filter(Boolean);
      return `<tr><td><strong>${esc(f.detail.split(":")[0])}</strong><span class="sub">${esc(x.issuer ? "issuer " + x.issuer : "")}</span></td>
        <td><code>${esc(f.location)}</code><span class="sub">${esc(f.source)}</span></td>
        <td>${esc(x.public_key_algorithm || f.algorithm)}</td><td>${esc(x.signature_algorithm || "–")}</td>
        <td>${day(x.not_after)}<span class="sub">${left == null ? "" : left < 0 ? "expired" : left + " days left"}</span></td>
        <td>${flags.map((t) => `<span class="pill">${t}</span>`).join(" ") || "–"}</td><td>${chip(f.risk)}</td></tr>`;
    });
    $("#cert-rows").innerHTML = rows.join("") || '<tr><td colspan="7" class="empty-state">No certificates in this scan.</td></tr>';
  }

  // ---------------------------------------------------------------- code
  $("#code-search").addEventListener("input", () => render());
  function code(fs) {
    const q = $("#code-search").value.trim().toLowerCase();
    const all = fs.filter((f) => f.source === "code");
    const rows = all.filter((f) => !q || [where(f), f.algorithm, f.detail, f.evidence || ""].join(" ").toLowerCase().includes(q));
    $("#code-count").textContent = `${rows.length} of ${all.length}`;
    $("#code-rows").innerHTML = rows.map((f) => `<tr><td><code>${esc(where(f))}</code><span class="sub">${esc(f.detail)}</span></td><td><strong>${esc(f.algorithm)}</strong></td><td>${esc(f.usage)}</td><td><code>${esc(f.evidence || "")}</code></td><td>${chip(f.risk)}</td></tr>`).join("")
      || '<tr><td colspan="5" class="empty-state">No code findings.</td></tr>';
  }

  // ---------------------------------------------------------------- inventory
  function inventory(fs) {
    const inv = {};
    fs.forEach((f) => {
      const a = (inv[f.algorithm] ||= { name: f.algorithm, items: [], sources: new Set() });
      a.items.push(f); a.sources.add(f.source);
    });
    const list = Object.values(inv).map((a) => ({ ...a, risk: worst(a.items) }))
      .sort((a, b) => RISK[b.risk].sev - RISK[a.risk].sev || b.items.length - a.items.length);
    const top = [...list].sort((a, b) => b.items.length - a.items.length).slice(0, 12);
    if (top.length) Viz.hbar($("#inv-chart"), top.map((a) => ({ label: a.name, value: a.items.length, tip: `<b>${esc(a.name)}</b><br>${a.items.length} occurrence(s) · ${RISK[a.risk].label}` })), { labelWidth: 170 });
    else $("#inv-chart").innerHTML = '<div class="empty-state">No algorithms found.</div>';
    $("#inv-rows").innerHTML = list.map((a) => {
      const w = a.items.find((f) => f.risk === a.risk);
      return `<tr><td><strong>${esc(a.name)}</strong></td><td>${chip(a.risk)}</td><td class="num">${a.items.length}</td><td>${[...a.sources].map((s) => `<span class="pill">${s}</span>`).join(" ")}</td><td class="hint">${esc(w.recommendation)}</td></tr>`;
    }).join("") || '<tr><td colspan="5" class="empty-state">Nothing yet.</td></tr>';
  }

  // ---------------------------------------------------------------- all findings
  const fRisk = seg("#f-risk", () => render());
  const fSource = seg("#f-source", () => render());
  $("#f-search").addEventListener("input", () => render());
  function allFindings(fs) {
    const q = $("#f-search").value.trim().toLowerCase(), r = fRisk(), so = fSource();
    const rows = fs.filter((f) => (!r || f.risk === r) && (!so || f.source === so) && (!q || [where(f), f.algorithm, f.usage, f.detail].join(" ").toLowerCase().includes(q)));
    $("#f-count").textContent = `${rows.length} of ${fs.length}`;
    $("#f-rows").innerHTML = rows.map((f) => `<tr><td>${chip(f.risk)}</td><td>${esc(f.source)}</td><td><code>${esc(where(f))}</code></td><td><strong>${esc(f.algorithm)}</strong></td><td>${esc(f.usage)}</td>
      <td>${esc(f.detail)}${f.evidence ? `<br><code>${esc(f.evidence)}</code>` : ""}<span class="sub">${esc(f.recommendation)}</span></td></tr>`).join("")
      || '<tr><td colspan="6" class="empty-state">No findings match.</td></tr>';
  }

  // ---------------------------------------------------------------- history
  function historyView() {
    const done = scans.filter((s) => s.status === "done" && s.score != null).slice().reverse();
    if (done.length) Viz.line($("#hist-chart"), done.map((s) => ({ label: when(s.created_at), value: s.score, display: `${s.score}/100`,
      tip: `<b>${esc(s.name)}</b><br>${esc(when(s.created_at))}<br>score ${s.score}/100 · ${s.total} findings` })), { max: 100, title: "readiness score per scan" });
    else $("#hist-chart").innerHTML = '<div class="empty-state">Finished scans appear here.</div>';
    $("#hist-rows").innerHTML = scans.map((s) => `<tr><td>${esc(when(s.created_at))}</td><td><strong>${esc(s.name)}</strong><span class="sub">${esc(s.status)}${s.error ? ": " + esc(s.error) : ""}</span></td>
      <td class="num">${s.score ?? "–"}</td>
      <td>${ORDER.filter((r) => s.counts[r]).map((r) => `<span class="chip c-${RISK[r].cls}" title="${RISK[r].label}"><span class="ico">${RISK[r].icon}</span>${s.counts[r]}</span>`).join(" ") || "–"}</td>
      <td class="num">${s.duration_s ?? "–"}s</td>
      <td class="num"><div class="row" style="justify-content:flex-end"><button class="btn sm" data-open="${s.id}">Open</button><button class="btn sm danger" data-del="${s.id}">Delete</button></div></td></tr>`).join("")
      || '<tr><td colspan="6" class="empty-state">No scans yet.</td></tr>';
  }
  $("#hist-rows").addEventListener("click", async (e) => {
    const o = e.target.closest("[data-open]"), d = e.target.closest("[data-del]");
    if (o) { await loadScans(o.dataset.open); show("overview"); }
    if (d && confirm("Delete this scan?")) { await api(`/api/scans/${d.dataset.del}`, { method: "DELETE" }); if (scan && scan.id === d.dataset.del) scan = null; await loadScans(); render(); }
  });

  // ---------------------------------------------------------------- new scan
  const PRESETS = { public: { tls: "cloudflare.com\nwww.google.com\ngithub.com", name: "Public sites" }, lab: { tls: "localhost:8443\nlocalhost:8444", name: "HybridPKI lab" } };
  document.addEventListener("click", (e) => {
    const p = e.target.closest("[data-preset]");
    if (!p) return;
    const f = $("#scan-form"), v = PRESETS[p.dataset.preset];
    f.tls.value = v.tls; f.name.value = v.name;
  });
  const lines = (t) => t.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  $("#scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const body = { name: f.name.value.trim() || null, tls: lines(f.tls.value), certs: lines(f.certs.value), code: lines(f.code.value),
      ca_file: f.ca_file.value.trim() || null, timeout: Number(f.timeout.value) || 6 };
    $("#scan-btn").disabled = true; $("#scan-msg").textContent = "";
    try {
      const { id } = await api("/api/scans", { method: "POST", body: JSON.stringify(body) });
      await loadScans(id);
      show("overview");
      toast("Scan started");
    } catch (err) { $("#scan-msg").textContent = err.message; }
    finally { $("#scan-btn").disabled = false; }
  });

  api("/api/info").then((i) => {
    $("#env-info").textContent = `qscan ${i.version} · ${i.openssl.split(" ").slice(0, 2).join(" ")} · ` +
      (i.full_pqc_handshake ? "full ML-DSA handshakes supported" : "hybrid groups detected with raw probes (full ML-DSA handshakes need OpenSSL 3.5+)");
  }).catch(() => {});

  loadScans(new URLSearchParams(location.search).get("scan") || undefined).then(() => show((location.hash || "#overview").slice(1))).catch((e) => toast("Error: " + e.message));
})();
