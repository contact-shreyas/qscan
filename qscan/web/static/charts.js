/* Small dependency-free SVG chart helpers shared by the HybridPKI and QScan dashboards.
   Specs: bars <= 20px thick with a 4px rounded data-end and a square baseline end, 2px lines,
   >= 8px markers with a 2px surface ring, hairline grid, value labels in text ink (never series colour),
   a hover tooltip on every mark. */
(function () {
  const NS = "http://www.w3.org/2000/svg";
  const fmt = new Intl.NumberFormat("en-US");

  // ---- tooltip -------------------------------------------------------------
  const tip = document.createElement("div");
  tip.className = "tooltip";
  tip.setAttribute("role", "tooltip");
  document.addEventListener("DOMContentLoaded", () => document.body.appendChild(tip));
  function showTip(html, x, y) {
    tip.innerHTML = html;
    tip.classList.add("show");
    const w = tip.offsetWidth, h = tip.offsetHeight;
    const left = Math.min(window.innerWidth - w - 8, Math.max(8, x + 12));
    const top = y - h - 12 < 8 ? y + 16 : y - h - 12;
    tip.style.left = left + "px";
    tip.style.top = top + "px";
  }
  function hideTip() { tip.classList.remove("show"); }
  document.addEventListener("mouseover", (e) => {
    const t = e.target.closest("[data-tip]");
    if (t) showTip(t.dataset.tip, e.clientX, e.clientY);
  });
  document.addEventListener("mousemove", (e) => {
    const t = e.target.closest("[data-tip]");
    if (t) showTip(t.dataset.tip, e.clientX, e.clientY); else if (!e.target.closest(".chart-line")) hideTip();
  });
  document.addEventListener("scroll", hideTip, true);

  function el(name, attrs, parent) {
    const n = document.createElementNS(NS, name);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    if (parent) parent.appendChild(n);
    return n;
  }
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

  function niceMax(v) {
    if (v <= 0) return 1;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
    return 10 * p;
  }
  // Pick a tick count whose step is a clean number (1, 2, 2.5, 5 x 10^n).
  function tickCount(max) {
    for (const n of [5, 4, 2]) {
      const step = max / n, p = Math.pow(10, Math.floor(Math.log10(step)));
      if ([1, 2, 2.5, 5, 10].some((m) => Math.abs(step / p - m) < 1e-9)) return n;
    }
    return 4;
  }
  const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
  const tickFmt = (max) => (v) => (max >= 10000 ? compact.format(v) : fmt.format(Math.round(v * 100) / 100));

  /** Horizontal bar chart, single series. rows: [{label, value, display?, tip?, alt?}] */
  function hbar(container, rows, opts = {}) {
    const draw = () => {
      container.innerHTML = "";
      const width = Math.max(260, container.clientWidth);
      const labelW = opts.labelWidth || 110;
      const valueW = 76;
      const rowH = 34, bar = 18, top = 6;
      const plotW = width - labelW - valueW;
      const max = opts.max || niceMax(Math.max(...rows.map((r) => r.value)));
      const height = top + rows.length * rowH + 22;
      const svg = el("svg", { class: "chart", viewBox: `0 0 ${width} ${height}`, height, role: "img", "aria-label": opts.title || "bar chart" }, container);
      // hairline grid at clean ticks + labels
      const n = tickCount(max), tf = opts.tick || tickFmt(max);
      for (let i = 0; i <= n; i++) {
        const x = labelW + (plotW * i) / n;
        el("line", { class: i === 0 ? "baseline" : "grid-line", x1: x, x2: x, y1: top - 2, y2: top + rows.length * rowH }, svg);
        const t = el("text", { x, y: height - 6, "text-anchor": i === 0 ? "start" : i === n ? "end" : "middle" }, svg);
        t.textContent = tf((max * i) / n);
      }
      rows.forEach((r, i) => {
        const y = top + i * rowH + (rowH - bar) / 2;
        const w = Math.max(r.value > 0 ? 2 : 0, (r.value / max) * plotW);
        const lab = el("text", { class: "cat", x: labelW - 10, y: y + bar / 2 + 4, "text-anchor": "end" }, svg);
        lab.textContent = r.label;
        // square at the baseline, 4px rounded data-end
        const rr = Math.min(4, w / 2), x0 = labelW, x1 = labelW + w;
        const d = `M${x0},${y} H${x1 - rr} Q${x1},${y} ${x1},${y + rr} V${y + bar - rr} Q${x1},${y + bar} ${x1 - rr},${y + bar} H${x0} Z`;
        el("path", { class: "bar" + (r.alt ? " alt" : ""), d }, svg);
        const v = el("text", { class: "val", x: x1 + 6, y: y + bar / 2 + 4 }, svg);
        v.textContent = r.display ?? fmt.format(r.value);
        el("rect", { class: "hit", x: 0, y: top + i * rowH, width, height: rowH,
          "data-tip": r.tip || `<b>${esc(r.label)}</b><br>${esc(r.display ?? fmt.format(r.value))}` }, svg);
      });
    };
    draw();
    observe(container, draw);
  }

  /** Line chart for one series over ordered points: [{label, value, tip?}] */
  function line(container, points, opts = {}) {
    const draw = () => {
      container.innerHTML = "";
      const width = Math.max(260, container.clientWidth), height = opts.height || 180;
      const pad = { l: 34, r: 16, t: 12, b: 24 };
      const max = opts.max ?? niceMax(Math.max(...points.map((p) => p.value)));
      const pw = width - pad.l - pad.r, ph = height - pad.t - pad.b;
      const svg = el("svg", { class: "chart chart-line", viewBox: `0 0 ${width} ${height}`, height, role: "img", "aria-label": opts.title || "line chart" }, container);
      const nt = tickCount(max), tf = tickFmt(max);
      for (let i = 0; i <= nt; i++) {
        const y = pad.t + ph - (ph * i) / nt;
        el("line", { class: i === 0 ? "baseline" : "grid-line", x1: pad.l, x2: width - pad.r, y1: y, y2: y }, svg);
        const t = el("text", { x: pad.l - 6, y: y + 4, "text-anchor": "end" }, svg);
        t.textContent = tf((max * i) / nt);
      }
      const n = points.length;
      const xs = points.map((_, i) => pad.l + (n === 1 ? pw / 2 : (pw * i) / (n - 1)));
      const ys = points.map((p) => pad.t + ph - (p.value / max) * ph);
      if (n > 1) {
        el("path", { class: "area", d: `M${xs[0]},${pad.t + ph} ` + xs.map((x, i) => `L${x},${ys[i]}`).join(" ") + ` L${xs[n - 1]},${pad.t + ph} Z` }, svg);
        el("path", { class: "line", d: xs.map((x, i) => `${i ? "L" : "M"}${x},${ys[i]}`).join(" ") }, svg);
      }
      const cross = el("line", { class: "grid-line", x1: 0, x2: 0, y1: pad.t, y2: pad.t + ph, visibility: "hidden" }, svg);
      points.forEach((p, i) => {
        el("circle", { class: "dot", cx: xs[i], cy: ys[i], r: i === n - 1 ? 5 : 4 }, svg);
        if (i === 0 || i === n - 1) {
          const t = el("text", { x: xs[i], y: height - 6, "text-anchor": n === 1 ? "middle" : i === 0 ? "start" : "end" }, svg);
          t.textContent = p.label;
        }
      });
      const last = points[n - 1];
      const lv = el("text", { class: "val", x: xs[n - 1], y: ys[n - 1] - 10, "text-anchor": "end" }, svg);
      lv.textContent = last.display ?? fmt.format(last.value);
      // crosshair hit areas
      const band = n === 1 ? pw : pw / (n - 1);
      points.forEach((p, i) => {
        const hit = el("rect", { class: "hit", x: Math.max(pad.l - band / 2, xs[i] - band / 2), y: pad.t, width: band, height: ph,
          "data-tip": p.tip || `<b>${esc(p.label)}</b><br>${esc(p.display ?? fmt.format(p.value))}` }, svg);
        hit.addEventListener("mouseenter", () => { cross.setAttribute("x1", xs[i]); cross.setAttribute("x2", xs[i]); cross.setAttribute("visibility", "visible"); });
        hit.addEventListener("mouseleave", () => cross.setAttribute("visibility", "hidden"));
      });
    };
    draw();
    observe(container, draw);
  }

  /** Tall segmented bar (one whole split into parts) + legend. parts: [{label, value, cls, icon, darkLabel?}] */
  function segbar(container, parts, opts = {}) {
    const total = parts.reduce((s, p) => s + p.value, 0);
    const bar = document.createElement("div");
    bar.className = "segbar";
    bar.setAttribute("role", "img");
    bar.setAttribute("aria-label", parts.map((p) => `${p.label}: ${p.value}`).join(", "));
    if (!total) {
      bar.innerHTML = `<div class="empty">${esc(opts.empty || "No data yet")}</div>`;
    }
    parts.filter((p) => p.value > 0).forEach((p) => {
      const d = document.createElement("div");
      d.style.flex = String(p.value);
      d.style.background = `var(--${p.cls})`;
      if (p.darkLabel) d.classList.add("dark-label");
      const share = Math.round((100 * p.value) / total);
      d.dataset.tip = `<b>${esc(p.label)}</b><br>${fmt.format(p.value)} (${share}%)`;
      d.textContent = share >= 9 ? `${share}%` : "";
      bar.appendChild(d);
    });
    const legend = document.createElement("div");
    legend.className = "legend";
    legend.innerHTML = parts.map((p) => `<span class="chip c-${p.cls}"><span class="ico" aria-hidden="true">${p.icon || ""}</span>${esc(p.label)} <b>${fmt.format(p.value)}</b></span>`).join("");
    container.innerHTML = "";
    container.append(bar, legend);
  }

  const observers = new WeakMap();
  function observe(node, fn) {
    if (observers.has(node)) observers.get(node).disconnect();
    let w = node.clientWidth;
    const ro = new ResizeObserver(() => { if (Math.abs(node.clientWidth - w) > 4) { w = node.clientWidth; fn(); } });
    ro.observe(node);
    observers.set(node, ro);
  }

  window.Viz = { hbar, line, segbar, fmt, esc, niceMax };
})();
