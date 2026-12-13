"use strict";
// Dashboard logic. All log content is attacker-controlled, so everything is inserted with textContent, never innerHTML.

const SEV = ["critical", "high", "medium", "low"];
const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const SERIES = [
  { key: "failed_logins", label: "Failed SSH logins", color: "#e0678a" },
  { key: "successful_logins", label: "Successful SSH logins", color: "#5ec2d6" },
  { key: "web_errors", label: "Web 4xx/5xx responses", color: "#a58be8" },
];
const state = { summary: null, alerts: [], events: [], tab: "alerts", sev: "", status: "", q: "", etype: "", selected: null };
const $ = (s) => document.querySelector(s);
const NS = "http://www.w3.org/2000/svg";

function h(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "css") for (const [p, val] of Object.entries(v)) n.style.setProperty(p, val);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return n;
}
function s(tag, props = {}, ...kids) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v);
  }
  kids.forEach((k) => n.append(k));
  return n;
}
const fmt = (ts) => (ts ? `${ts.slice(0, 10)} ${ts.slice(11, 19)}` : "-");
const sevColor = (x) => `var(--${x})`;
const pill = (sev) => h("span", { class: "pill", css: { "--c": sevColor(sev) }, text: SEV_LABEL[sev] || sev });

async function api(path, opts) {
  let res;
  try { res = await fetch(path, opts); } catch { throw new Error("Cannot reach the server. Is it still running?"); }
  let body = null;
  try { body = await res.json(); } catch { /* non-JSON */ }
  if (!res.ok) throw new Error((body && body.error) || `Request failed (${res.status}).`);
  return body;
}
function notice(msg, kind = "ok") {
  const box = $("#notice");
  box.replaceChildren(msg ? h("p", { class: kind, text: msg }) : "");
}
async function guarded(fn) {
  try { await fn(); } catch (e) { notice(e.message, "error"); }
}

async function refresh() {
  const qs = new URLSearchParams();
  if (state.sev) qs.set("severity", state.sev);
  if (state.status) qs.set("status", state.status);
  if (state.q) qs.set("q", state.q);
  const evqs = new URLSearchParams({ limit: "200" });
  if (state.q) evqs.set("q", state.q);
  if (state.etype) evqs.set("type", state.etype);
  [state.summary, state.alerts, state.events] = await Promise.all([
    api("/api/summary"), api(`/api/alerts?${qs}`), state.tab === "events" ? api(`/api/events?${evqs}`) : Promise.resolve(state.events),
  ]);
  render();
}

// ------------------------------------------------------------------ rendering
function render() {
  const sum = state.summary;
  const r = sum.time_range;
  $("#range").textContent = sum.events_total
    ? `${sum.events_total.toLocaleString()} events from ${fmt(r.first)} to ${fmt(r.last)} UTC`
    : "No data loaded";
  const app = $("#app");
  const refocus = document.activeElement && document.activeElement.id === "search";
  if (!sum.events_total) { app.replaceChildren(emptyState()); closeDrawer(); return; }
  app.replaceChildren(kpis(sum), h("div", { class: "row" }, timelinePanel(sum), h("div", { class: "side" }, sourcesPanel(sum), techPanel(sum))), listPanel());
  if (refocus) { const i = $("#search"); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }
  if (state.selected) {
    const open = state.alerts.find((a) => a.id === state.selected) || null;
    if (open) renderDrawer(open); else closeDrawer();
  }
}

function emptyState() {
  return h("section", { class: "empty" },
    h("h2", { text: "No logs analysed yet" }),
    h("p", { text: "Load the bundled sample logs to see detections for SSH brute force, password spraying, web attacks and more, or upload your own Linux auth.log or nginx access log." }),
    h("button", { class: "btn primary", type: "button", onclick: loadSample, text: "Load sample data" }));
}

function kpis(sum) {
  const tiles = SEV.map((sev) => h("button", {
    class: "kpi", type: "button", "aria-pressed": String(state.sev === sev), css: { "--c": sevColor(sev) },
    onclick: () => { state.sev = state.sev === sev ? "" : sev; guarded(refresh); },
  }, h("b", { text: sum.by_severity[sev] }), h("span", { text: `${SEV_LABEL[sev]} alerts` })));
  tiles.push(h("div", { class: "kpi static" }, h("b", { text: sum.alerts_open }), h("span", { text: `Open of ${sum.alerts_total} alerts` })));
  return h("section", { class: "kpis", "aria-label": "Alert counts by severity" }, tiles);
}

function timelinePanel(sum) {
  const data = sum.timeline;
  const W = 760, H = 340, L = 50, R = 8, T = 10, B = 110;
  const innerW = W - L - R, innerH = H - T - B;
  const totals = data.map((d) => SERIES.reduce((n, x) => n + d[x.key], 0));
  const max = Math.max(5, ...totals);
  const step = niceStep(max);
  const top = Math.ceil(max / step) * step;
  const bw = innerW / data.length;
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Hourly event volume with alert markers" });
  for (let v = 0; v <= top; v += step) {
    const y = T + innerH - (v / top) * innerH;
    svg.append(s("line", { class: "grid", x1: L, x2: W - R, y1: y, y2: y }));
    const t = s("text", { x: L - 6, y: y + 4, "text-anchor": "end" }); t.textContent = v; svg.append(t);
  }
  data.forEach((d, i) => {
    let y = T + innerH;
    const x = L + i * bw + bw * 0.15, w = bw * 0.7;
    const tip = s("title"); tip.textContent = `${d.hour.replace("T", " ")}:00 UTC\n` + SERIES.map((x2) => `${x2.label}: ${d[x2.key]}`).join("\n");
    const g = s("g"); g.append(tip);
    SERIES.forEach((x2) => {
      const hh = (d[x2.key] / top) * innerH;
      if (hh <= 0) return;
      y -= hh;
      g.append(s("rect", { x, y, width: w, height: hh, fill: x2.color }));
    });
    svg.append(g);
    if (data.length <= 36 ? i % 3 === 0 : i % Math.ceil(data.length / 12) === 0) {
      const t = s("text", { x: x + w / 2, y: T + innerH + 15, "text-anchor": "middle" }); t.textContent = `${d.hour.slice(11)}:00`; svg.append(t);
    }
  });
  // Alert track: one dot per alert at its first-seen hour, stacked when several share an hour.
  const idx = Object.fromEntries(data.map((d, i) => [d.hour, i]));
  const stack = {};
  const label = s("text", { x: L - 6, y: T + innerH + 42, "text-anchor": "end" }); label.textContent = "Alerts"; svg.append(label);
  const colors = { critical: "#ff5a64", high: "#ff9440", medium: "#f2cc4d", low: "#6aaee6" };
  [...state.alerts].reverse().forEach((a) => {
    const i = idx[a.first_seen.slice(0, 13)];
    if (i == null) return;
    const k = (stack[i] = (stack[i] || 0) + 1) - 1;
    const cx = L + i * bw + bw / 2, cy = T + innerH + 38 + Math.min(k, 5) * 12;
    const tip = s("title"); tip.textContent = `${SEV_LABEL[a.severity]}: ${a.title}`;
    const dot = s("circle", { class: "alert-dot", cx, cy, r: 4, fill: colors[a.severity], tabindex: 0, role: "button", "aria-label": `${SEV_LABEL[a.severity]} alert: ${a.title}`,
      onclick: () => openAlert(a.id), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openAlert(a.id); } } });
    dot.append(tip); svg.append(dot);
  });
  return h("section", { class: "panel chart" },
    h("header", {}, h("h2", { text: "Activity by hour" }),
      h("div", { class: "legend" }, SERIES.map((x) => h("span", {}, h("i", { css: { background: x.color } }), x.label)))),
    svg);
}
function niceStep(max) { const raw = max / 4; const p = Math.pow(10, Math.floor(Math.log10(raw))); return [1, 2, 5, 10].map((m) => m * p).find((v) => v >= raw); }

function sourcesPanel(sum) {
  const list = sum.top_sources;
  const max = Math.max(1, ...list.map((x) => x.events));
  return h("section", { class: "panel" },
    h("header", {}, h("h2", { text: "Top sources" }), h("span", { class: "muted", text: "by alert severity" })),
    list.length ? h("ul", { class: "sources" }, list.map((x) => h("li", {},
      h("button", { type: "button", title: `Filter alerts for ${x.ip}`, onclick: () => { state.q = x.ip; state.tab = "alerts"; guarded(refresh); } },
        h("span", { class: "top-line" }, h("span", { class: "dot", css: { "--c": sevColor(x.severity) } }), h("span", { class: "ip", text: x.ip }),
          h("span", { class: "n", text: `${x.alerts} alert${x.alerts > 1 ? "s" : ""}, ${x.events} events` })),
        h("span", { class: "bar" }, h("i", { css: { "--w": `${(x.events / max) * 100}%`, "--c": sevColor(x.severity) } })))))
    ) : h("p", { class: "muted", text: "No alerting sources." }));
}

function techPanel(sum) {
  return h("section", { class: "panel" },
    h("header", {}, h("h2", { text: "ATT&CK techniques observed" })),
    sum.mitre.length ? h("ul", { class: "tech" }, sum.mitre.map((t) => h("li", {}, h("code", { text: t.id }), h("span", { text: t.name }), h("span", { class: "n", text: t.alerts })))) : h("p", { class: "muted", text: "None yet." }));
}

function listPanel() {
  const filters = h("div", { class: "filters" },
    h("input", { id: "search", type: "search", placeholder: "Search IP, user or text", "aria-label": "Search", value: state.q,
      oninput: debounce((e) => { state.q = e.target.value.trim(); guarded(refresh); }) }),
    state.tab === "alerts"
      ? h("select", { "aria-label": "Filter by status", onchange: (e) => { state.status = e.target.value; guarded(refresh); } },
        [["", "All statuses"], ["open", "Open"], ["acknowledged", "Acknowledged"], ["closed", "Closed"]].map(([v, t]) => h("option", { value: v, selected: state.status === v, text: t })))
      : h("select", { "aria-label": "Filter by event type", onchange: (e) => { state.etype = e.target.value; guarded(refresh); } },
        [["", "All event types"], ["ssh_failed", "SSH failed"], ["ssh_accepted", "SSH accepted"], ["sudo_command", "Sudo command"], ["sudo_auth_failure", "Sudo failure"], ["user_added", "User added"], ["http_request", "HTTP request"]]
          .map(([v, t]) => h("option", { value: v, selected: state.etype === v, text: t }))));
  const tab = (id, text) => h("button", { class: "tab", type: "button", role: "tab", "aria-selected": String(state.tab === id), onclick: () => { state.tab = id; guarded(refresh); } }, text);
  const panel = h("section", { class: "panel" },
    h("header", {}, h("div", { class: "tabs", role: "tablist" }, tab("alerts", `Alerts (${state.alerts.length})`), tab("events", "Raw events")), filters),
    state.tab === "alerts" ? alertsTable() : eventsTable());
  return panel;
}
function debounce(fn, ms = 250) {
  let t; return (e) => { clearTimeout(t); t = setTimeout(() => fn(e), ms); };
}

function alertsTable() {
  if (!state.alerts.length) return h("p", { class: "none", text: "No alerts match these filters." });
  const rows = state.alerts.map((a) => h("tr", {
    class: `clickable ${state.selected === a.id ? "selected" : ""} status-${a.status}`, tabindex: 0,
    onclick: () => openAlert(a.id), onkeydown: (e) => { if (e.key === "Enter") openAlert(a.id); },
  },
    h("td", {}, pill(a.severity)),
    h("td", { text: a.title }),
    h("td", { class: "mono", text: a.src_ip || a.user || "-" }),
    h("td", {}, a.mitre.map((m) => h("span", { class: "chip", text: m.id }))),
    h("td", { class: "num", text: a.count }),
    h("td", { class: "mono", text: fmt(a.first_seen) }),
    h("td", { text: a.status[0].toUpperCase() + a.status.slice(1) })));
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Severity", "Alert", "Source", "ATT&CK", "Events", "First seen (UTC)", "Status"].map((t) => h("th", { text: t })))),
    h("tbody", {}, rows)));
}

function eventsTable() {
  if (!state.events.length) return h("p", { class: "none", text: "No events match these filters." });
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Time (UTC)", "Type", "Source", "Log line"].map((t) => h("th", { text: t })))),
    h("tbody", {}, state.events.map((e) => h("tr", {},
      h("td", { class: "mono", text: fmt(e.ts) }), h("td", { text: e.etype }), h("td", { class: "mono", text: e.src_ip || e.user || "-" }), h("td", { class: "raw", text: e.raw }))))));
}

// --------------------------------------------------------------------- drawer
function openAlert(id) {
  state.selected = id;
  const a = state.alerts.find((x) => x.id === id);
  if (a) { renderDrawer(a); }
  document.querySelectorAll("tbody tr.clickable").forEach((tr) => tr.classList.remove("selected"));
}
function renderDrawer(a) {
  const d = $("#drawer");
  const meta = [["Source IP", a.src_ip], ["User", a.user], ["Host", a.host], ["Events", a.count], ["First seen", fmt(a.first_seen)], ["Last seen", fmt(a.last_seen)]]
    .filter(([, v]) => v != null && v !== "");
  d.replaceChildren(
    h("div", { class: "head" }, pill(a.severity), h("button", { class: "btn ghost", type: "button", onclick: closeDrawer, "aria-label": "Close alert details", text: "Close" })),
    h("h2", { text: a.title }),
    h("dl", { class: "meta" }, meta.map(([k, v]) => h("div", {}, h("dt", { text: k }), h("dd", { text: v })))),
    h("h3", { text: "What happened" }), h("p", { text: a.description }),
    h("h3", { text: "Recommended response" }), h("p", { text: a.recommendation }),
    h("h3", { text: "ATT&CK techniques" }), h("div", {}, a.mitre.map((m) => h("span", { class: "chip", text: `${m.id} ${m.name}` }))),
    h("h3", { text: "Triage status" }),
    h("div", { class: "statusbar" }, ["open", "acknowledged", "closed"].map((st) => h("button", {
      class: "btn", type: "button", "aria-pressed": String(a.status === st),
      onclick: () => guarded(async () => { await api(`/api/alerts/${a.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status: st }) }); await refresh(); }),
      text: st[0].toUpperCase() + st.slice(1) }))),
    h("h3", { text: "Evidence (raw log lines)" }), h("pre", { class: "evidence", text: a.evidence.join("\n") }));
  d.hidden = false;
  d.querySelector(".head button").focus({ preventScroll: true });
}
function closeDrawer() { state.selected = null; $("#drawer").hidden = true; document.querySelectorAll("tbody tr.selected").forEach((tr) => tr.classList.remove("selected")); }
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#drawer").hidden) closeDrawer(); });

// -------------------------------------------------------------------- actions
async function loadSample() {
  const b = $("#btn-sample"); b.disabled = true;
  await guarded(async () => {
    const r = await api("/api/load-sample", { method: "POST" });
    const parsed = r.files.reduce((n, f) => n + f.parsed, 0);
    const dup = r.files.every((f) => f.duplicate);
    await refresh();
    notice(dup ? "Sample data was already loaded." : `Analysed ${parsed.toLocaleString()} events from ${r.files.length} sample files.`);
  });
  b.disabled = false;
}
$("#btn-sample").addEventListener("click", loadSample);
$("#btn-reset").addEventListener("click", () => guarded(async () => {
  if (!window.confirm("Delete all events and alerts?")) return;
  await api("/api/reset", { method: "POST" }); state.selected = null; state.q = ""; state.sev = ""; state.status = ""; notice("All data cleared."); await refresh();
}));
$("#file").addEventListener("change", (e) => guarded(async () => {
  const file = e.target.files[0]; if (!file) return;
  const fd = new FormData(); fd.append("file", file);
  const r = await api("/api/ingest", { method: "POST", body: fd });
  e.target.value = "";
  await refresh();
  notice(r.duplicate ? `${r.filename} was already ingested.` : `${r.filename}: ${r.parsed} events parsed from ${r.lines} lines (${r.format}). ${r.alerts_total} alerts in total.`);
}));

guarded(refresh);
