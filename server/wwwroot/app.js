// EFD Admin Console front end. All data is rendered with textContent, never as HTML.
"use strict";

const state = { csrf: null, user: null, role: "Admin", view: "overview", fingerprint: "", port: 8443, timer: null, version: "", activeSel: null, changeV: null, lastFull: 0, polling: false, ui: { showApps: false, appFilter: "", graphMed: true, graphTypes: [], graphSevs: ["Critical", "High", "Medium"], graphOnline: false } };
const $ = (id) => document.getElementById(id);
const SEVS = ["Critical", "High", "Medium", "Low", "Info"];

// ------------------------------------------------------------ theme (dark / light / system), kept per browser

const media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;
// Themes: dark, light, slate (dark gray sidebar, light gray workspace, purple-gray accents), or system.
const THEMES = [["dark", "Dark"], ["light", "Light"], ["slate", "Slate purple"], ["system", "Match Windows"]];
function themePref() { try { return localStorage.getItem("efd_theme") || "dark"; } catch { return "dark"; } }
function applyTheme(pref) {
  const t = pref === "system" ? (media && media.matches ? "light" : "dark") : pref;
  document.documentElement.setAttribute("data-theme", ["light", "slate"].includes(t) ? t : "dark");
}
function setTheme(pref) { try { localStorage.setItem("efd_theme", pref); } catch { } applyTheme(pref); }
applyTheme(themePref());
if (media && media.addEventListener) media.addEventListener("change", () => { if (themePref() === "system") applyTheme("system"); });

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    // CSP forbids style attributes; set the properties through CSSOM instead (allowed, and instant).
    else if (k === "style") String(v).split(";").forEach((d) => { const i = d.indexOf(":"); if (i > 0) el.style.setProperty(d.slice(0, i).trim(), d.slice(i + 1).trim()); });
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

function svg(tag, attrs, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v); else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}

async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: "same-origin" };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  if (method !== "GET" && state.csrf) opt.headers["X-EFD-CSRF"] = state.csrf;
  const r = await fetch(path, opt);
  let data = null;
  try { data = await r.json(); } catch { /* empty body */ }
  if (r.status === 401 && !path.startsWith("/api/auth/")) { showAuth("login"); throw new Error("Signed out"); }
  if (!r.ok) throw new Error((data && data.error) || ("Request failed (" + r.status + ")"));
  return data;
}

// Binary download (PDF) or raw upload (packages).
async function apiRaw(method, path, body, contentType) {
  const opt = { method, headers: {}, credentials: "same-origin" };
  if (body !== undefined) {
    opt.headers["Content-Type"] = contentType || "application/json";
    opt.body = contentType ? body : JSON.stringify(body);
  }
  if (method !== "GET" && state.csrf) opt.headers["X-EFD-CSRF"] = state.csrf;
  const r = await fetch(path, opt);
  if (r.status === 401) { showAuth(false); throw new Error("Signed out"); }
  if (!r.ok) { let m = "Request failed (" + r.status + ")"; try { m = (await r.json()).error || m; } catch { } throw new Error(m); }
  return r;
}

async function downloadPdf(method, path, body, fallbackName) {
  const r = await apiRaw(method, path, body);
  const cd = r.headers.get("Content-Disposition") || "";
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
  saveBlob(await r.blob(), m ? decodeURIComponent(m[1]) : fallbackName);
}

function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = h("a", { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

function toast(msg, isError) {
  const t = h("div", { class: "toast" + (isError ? " err" : "") }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), 4000);
}

// ------------------------------------------------------------ formatting

const when = (s) => {
  if (!s) return "never";
  const d = new Date(s), sec = (Date.now() - d) / 1000;
  if (sec < 60) return "just now";
  if (sec < 3600) return Math.floor(sec / 60) + " min ago";
  if (sec < 86400) return Math.floor(sec / 3600) + " h ago";
  return d.toLocaleString();
};
const sev = (s) => h("span", { class: "sev sev-" + String(s || "none").toLowerCase() }, s || "None");
const verdict = (v) => v ? sev(v === "NONE" ? "Clean" : v[0] + v.slice(1).toLowerCase()) : h("span", { class: "muted" }, "no report");
const online = (a) => h("span", {}, h("span", { class: "dot" + (a.online ? " on" : "") }), a.online ? "Online" : "Offline");
const name = (a) => a.label ? a.hostname + " (" + a.label + ")" : a.hostname;
const bytes = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : n > 1024 ? Math.round(n / 1024) + " KB" : n + " B";

function table(cols, rows, onclick) {
  if (!rows.length) return h("div", { class: "empty card" }, "Nothing to show yet.");
  return h("table", {},
    h("thead", {}, h("tr", {}, cols.map((c) => h("th", {}, c[0])))),
    h("tbody", {}, rows.map((r) => h("tr", { class: onclick ? "click" : null, onclick: onclick ? () => onclick(r) : null },
      cols.map((c) => { const v = c[1](r); return h("td", { class: c[2] || null }, v == null ? "" : v); })))));
}

// ------------------------------------------------------------ selectable findings table
// Checkbox per row, Ctrl+A selects every row, Delete deletes the selection, Esc clears it.
// Bulk actions: delete, export CSV, export PDF.

function findingsTable(cols, rows, opt) {
  opt = opt || {};
  const selected = new Set();
  const bar = h("div", { class: "selbar hidden" });
  const head = h("input", { type: "checkbox", title: "Select all (Ctrl+A)", "aria-label": "Select all findings" });
  const boxes = [];
  let openFinding = null;
  const sel = {
    rows, selected,
    all() { rows.forEach((r) => selected.add(r.id)); sync(); },
    none() { selected.clear(); sync(); },
    del() { if (selected.size) confirmDelete(rows.filter((r) => selected.has(r.id)), opt.onChanged); },
  };
  function sync() {
    boxes.forEach(([cb, r, tr]) => { cb.checked = selected.has(r.id); tr.classList.toggle("selected", cb.checked); });
    head.checked = rows.length > 0 && selected.size === rows.length;
    head.indeterminate = selected.size > 0 && selected.size < rows.length;
    const picked = rows.filter((r) => selected.has(r.id));
    bar.classList.toggle("hidden", picked.length === 0);
    bar.replaceChildren(
      h("b", {}, picked.length + " selected"),
      h("button", { class: "danger", onclick: () => sel.del(), title: "Remove from the console only" }, "Delete"),
      isViewer() ? null : h("button", { class: "danger", onclick: () => removeFromDrive(picked, false, opt.onChanged), title: "Remove the item from the endpoint's drive (browser history, hosts file, DNS cache, file) and from the console" }, "Delete permanently"),
      h("button", { class: "glow", onclick: () => exportPdf(picked, opt.title, opt.filter, picked).catch((e) => toast(e.message, true)) }, "Export PDF"),
      h("button", { class: "glow", onclick: () => exportXlsx(picked, opt.title, opt.filter).catch((e) => toast(e.message, true)) }, "Export Excel"),
      h("button", { class: "glow", onclick: () => exportCsv(picked) }, "Export CSV"),
      h("button", { class: "ghost", onclick: () => sel.none() }, "Clear"),
      h("span", { class: "muted small" }, "Ctrl+A selects all, Delete removes, Esc clears"));
  }
  head.addEventListener("change", () => (head.checked ? sel.all() : sel.none()));
  const wrap = h("div", { class: "findings", tabindex: "-1", onfocusin: () => (state.activeSel = sel), onclick: () => (state.activeSel = sel) });
  state.activeSel = sel;
  if (!rows.length) { wrap.append(h("div", { class: "empty card" }, opt.empty || "No findings.")); return wrap; }
  const tb = h("tbody", {});
  for (const r of rows) {
    const cb = h("input", { type: "checkbox", "aria-label": "Select finding" });
    const tr = h("tr", { class: "click" },
      h("td", { class: "cb", onclick: (e) => e.stopPropagation() }, cb),
      cols.map((c) => { const v = c[1](r); return h("td", { class: c[2] || null }, v == null ? "" : v); }));
    cb.addEventListener("change", () => { cb.checked ? selected.add(r.id) : selected.delete(r.id); sync(); });
    tr.addEventListener("click", (e) => {
      if (e.ctrlKey || e.metaKey) { selected.has(r.id) ? selected.delete(r.id) : selected.add(r.id); sync(); return; }
      if (e.shiftKey && selected.size) {
        const idx = rows.indexOf(r), last = rows.findIndex((x) => selected.has(x.id));
        rows.slice(Math.min(idx, last), Math.max(idx, last) + 1).forEach((x) => selected.add(x.id)); sync(); return;
      }
      openFinding(r);
    });
    boxes.push([cb, r, tr]);
    tb.append(tr);
  }
  const allBar = isViewer() ? null : h("div", { class: "row allbar" },
    h("button", { class: "danger", onclick: () => removeFromDrive(rows, true, opt.onChanged),
      title: "Delete every finding in this list permanently from the endpoints' drives (asks Yes or No first)" }, "Delete all permanently (" + rows.length + ")"));
  let current = null;
  const openRow = opt.onOpen || findingDetails;
  openFinding = (r) => { if (current) current.classList.remove("current"); current = boxes.find((b) => b[1] === r)?.[2] || null; if (current) current.classList.add("current"); openRow(r); };
  wrap.append(allBar, bar, h("table", {}, h("thead", {}, h("tr", {}, h("th", { class: "cb" }, head), cols.map((c) => h("th", {}, c[0])))), tb));
  sync();
  return wrap;
}

// Esc leaves the Endpoints graph full screen view (before anything else uses Esc).
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || !state.ui || !state.ui.graphFull || $("dlg").open) return;
  e.preventDefault(); e.stopImmediatePropagation();
  state.ui.graphFull = false;
  document.body.classList.remove("kg-fullscreen");
  document.querySelectorAll(".kg-wrap.full").forEach((w) => w.classList.remove("full"));
  render(true);
}, true);

document.addEventListener("keydown", (e) => {
  const t = e.target, typing = t && (t.tagName === "INPUT" && t.type !== "checkbox" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable);
  const sel = state.activeSel;
  if (typing || $("dlg").open || !sel || !document.contains(document.querySelector(".findings"))) return;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a") { e.preventDefault(); sel.all(); }
  else if (e.key === "Delete" && sel.selected.size) { e.preventDefault(); sel.del(); }
  else if (e.key === "Escape" && sel.selected.size) { sel.none(); }
});

function confirmDelete(list, onChanged) {
  const reason = h("input", { maxlength: "300", placeholder: "e.g. false positive, accepted risk, fixed" });
  const shown = list.slice(0, 8);
  dialog(list.length === 1 ? "Delete this finding?" : "Delete " + list.length + " findings?", [
    h("ul", { class: "dellist" }, shown.map((f) => h("li", {}, sev(f.severity), " ", h("b", {}, f.indicator || "(no indicator)"),
      f.hostname ? h("span", { class: "muted" }, " on " + f.hostname) : null)),
      list.length > shown.length ? h("li", { class: "muted" }, "and " + (list.length - shown.length) + " more") : null),
    h("p", { class: "muted small" }, "The finding is removed from the console database and the report counts and endpoint verdict are recalculated. Nothing changes on the endpoint. Each deletion is written to the audit log."),
    h("label", {}, "Reason (optional, kept in the audit log)", reason)],
    list.length === 1 ? "Delete finding" : "Delete " + list.length + " findings", async () => {
      const r = await api("POST", "/api/findings/delete", { ids: list.map((f) => f.id), reason: reason.value });
      toast(r.deleted + " finding(s) deleted");
      closeDetails();
      if (onChanged) onChanged(); else render(true);
    }, true);
}

function exportCsv(list) {
  const cols = ["severity", "hostname", "module", "category", "indicator", "path", "evidence", "action", "received"];
  const q = (v) => '"' + String(v == null ? "" : v).replace(/"/g, '""') + '"';
  const text = "\ufeff" + cols.map(q).join(",") + "\r\n" + list.map((f) => cols.map((c) => q(f[c])).join(",")).join("\r\n");
  saveBlob(new Blob([text], { type: "text/csv" }), "EFD_findings_" + new Date().toISOString().slice(0, 16).replace(/[:T]/g, "") + ".csv");
}

// "Case details" for the forensic case-report PDF; the last values are remembered in this browser.
function askCaseDetails(defaultCase) {
  return new Promise((resolve) => {
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem("efd.caseDetails") || "{}"); } catch { }
    const field = (label, key, value, multi) => {
      const input = multi ? h("textarea", { rows: 4, maxlength: 4000 }) : h("input", { maxlength: 120 });
      input.value = value || "";
      input.dataset.key = key;
      return h("label", { class: "field" }, label, input);
    };
    const nodes = [
      h("p", { class: "muted" }, "These details go on the cover page, in the page header and in the sign-off block."),
      field("Case number", "caseNumber", saved.caseNumber || defaultCase || ""),
      field("Case name", "caseName", saved.caseName),
      field("Examiner", "examiner", saved.examiner || state.user || ""),
      field("Organization", "organization", saved.organization),
      field("Examiner notes", "notes", saved.notes, true),
    ];
    let done = false;
    dialog("Case details for the PDF report", nodes, "Create PDF", async () => {
      const v = {};
      for (const el of $("dlgBody").querySelectorAll("[data-key]")) v[el.dataset.key] = el.value.trim();
      if (!v.caseNumber) throw new Error("Enter a case number.");
      try { localStorage.setItem("efd.caseDetails", JSON.stringify(v)); } catch { }
      done = true; resolve(v);
    });
    $("dlg").addEventListener("close", () => { if (!done) resolve(null); }, { once: true });
  });
}

function caseQuery(v) {
  return "?" + Object.entries(v).map(([k, x]) => encodeURIComponent(k) + "=" + encodeURIComponent(x)).join("&");
}

async function exportPdf(list, title, filter, bookmarks) {
  const cd = await askCaseDetails("");
  if (!cd) return;
  return downloadPdf("POST", "/api/findings/pdf", Object.assign({ ids: list.map((f) => f.id), bookmarks: (bookmarks || []).map((f) => f.id), title: title || "EFD Findings Report", filter: filter || "" }, cd), "EFD_Findings.pdf");
}

function exportXlsx(list, title, filter) {
  return downloadPdf("POST", "/api/findings/xlsx", { ids: list.map((f) => f.id), title: title || "EFD Findings Report", filter: filter || "" }, "EFD_Findings.xlsx");
}

// IP addresses as a horizontal row of chips (the agent reports them comma separated).
function ipChips(ip) {
  const list = String(ip || "").split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean);
  if (!list.length) return h("span", { class: "muted" }, "none reported");
  return h("div", { class: "chips" }, list.map((x) => h("span", { class: "chip", title: x.includes(":") ? "IPv6" : "IPv4" }, x)));
}

const STATUS_CLASS = { Open: "st-open", Contained: "st-contained", Done: "st-done" };
const statusPill = (s) => h("span", { class: "pill " + (STATUS_CLASS[s] || "") }, s);

// ------------------------------------------------------------ donut chart (SVG)

const SEV_COLOR = { Critical: "var(--crit)", High: "var(--high)", Medium: "var(--med)", Low: "var(--low)", Info: "var(--muted)", Clean: "var(--ok)" };

function donut(title, parts, opt) {
  opt = opt || {};
  const total = parts.reduce((s, p) => s + p.value, 0);
  const R = 52, C = 2 * Math.PI * R;
  const g = svg("g", { transform: "rotate(-90 70 70)" });
  g.append(svg("circle", { cx: 70, cy: 70, r: R, fill: "none", stroke: "var(--line)", "stroke-width": 22 }));
  let off = 0;
  for (const p of parts) {
    if (!p.value) continue;
    const len = C * p.value / total;
    const seg = svg("circle", {
      cx: 70, cy: 70, r: R, fill: "none", stroke: p.color, "stroke-width": opt.active === p.key ? 28 : 22,
      "stroke-dasharray": len + " " + (C - len), "stroke-dashoffset": -off, class: (opt.onPick ? "seg click" : "seg") + (opt.active === p.key ? " active" : ""),
      "data-key": p.key,
      onclick: opt.onPick ? () => opt.onPick(p.key) : null,
      onmouseenter: () => hover(p.key, true), onmouseleave: () => hover(p.key, false),
    }, svg("title", {}, p.label + ": " + p.value + (opt.onPick ? " (click to filter)" : "")));
    seg.style.setProperty("--glow", p.color); // CSSOM is allowed by the strict CSP; a style attribute is not
    g.append(seg);
    off += len;
  }
  const chart = svg("svg", { viewBox: "0 0 140 140", width: 150, height: 150, role: "img", "aria-label": title },
    g, svg("text", { x: 70, y: 68, "text-anchor": "middle", class: "dn" }, String(total)),
    svg("text", { x: 70, y: 86, "text-anchor": "middle", class: "dl" }, opt.unit || "total"));
  // Hovering a slice or its legend row makes the slice glow and highlights both.
  function hover(key, on) {
    g.querySelectorAll(".seg").forEach((x) => x.classList.toggle("hl", on && x.getAttribute("data-key") === key));
    legend.querySelectorAll(".lg").forEach((x) => x.classList.toggle("hl", on && x.getAttribute("data-key") === key));
  }
  const legend = h("div", { class: "legend" }, parts.map((p) => h("div", {
    class: "lg" + (opt.onPick ? " click" : "") + (opt.active === p.key ? " active" : ""), onclick: opt.onPick ? () => opt.onPick(p.key) : null,
    "data-key": p.key, onmouseenter: () => hover(p.key, true), onmouseleave: () => hover(p.key, false),
  }, h("span", { class: "sw sw-" + p.key.toLowerCase() }), h("span", { class: "grow" }, p.label),
    h("b", {}, p.value), h("span", { class: "muted small" }, total ? Math.round(100 * p.value / total) + "%" : "0%"))));
  return h("div", { class: "card donut" }, h("h3", {}, title), h("div", { class: "row nowrap" }, chart, legend));
}

// ------------------------------------------------------------ dialogs

function dialog(title, bodyNodes, okText, onOk, danger) {
  const dlg = $("dlg");
  $("dlgTitle").textContent = title;
  $("dlgBody").replaceChildren(...bodyNodes);
  $("dlgError").textContent = "";
  $("dlgOk").textContent = okText || "OK";
  $("dlgOk").className = danger ? "danger" : "primary";
  $("dlgOk").classList.toggle("hidden", !onOk);
  $("dlgCancel").textContent = onOk ? "Cancel" : "Close";
  if (dlg.open) dlg.close(); // a second dialog (e.g. Respond from a details popup) replaces the first
  $("dlgOk").onclick = async (e) => {
    e.preventDefault();
    try { $("dlgOk").disabled = true; await onOk(); dlg.close(); }
    catch (err) { $("dlgError").textContent = err.message; }
    finally { $("dlgOk").disabled = false; }
  };
  dlg.showModal();
}

// ------------------------------------------------------------ auth

async function boot() {
  const st = await api("GET", "/api/auth/state");
  state.fingerprint = st.fingerprint;
  state.version = st.version || "";
  state.build = st.build || "";
  state.port = st.port || state.port;
  $("authFp").textContent = st.fingerprint;
  $("verText").textContent = state.version ? "v" + state.version : "";
  if (st.setupRequired) return showAuth("setup");
  try {
    const me = await api("GET", "/api/auth/me");
    state.user = me.username; state.csrf = me.csrf; state.role = me.role || "Admin";
    showShell();
  } catch { showAuth("login"); }
}

const isLocalHost = () => ["localhost", "127.0.0.1", "[::1]", "::1"].includes(location.hostname);

// mode: "login" or "setup" (first administrator, on the server itself). There is no self-service sign-up:
// Admins add users under Settings > Users.
function showAuth(mode) {
  if (mode === true) mode = "setup"; else if (mode !== "setup") mode = "login";
  clearInterval(state.timer);
  stopStream();
  $("shell").classList.add("hidden");
  $("auth").classList.remove("hidden");
  const setup = mode === "setup";
  $("authTitle").textContent = setup ? "Create the first administrator" : "Sign in";
  $("authHint").textContent = setup
    ? (isLocalHost()
      ? "Welcome to EFD. No account exists yet: choose the administrator's username and a password of at least 12 characters. You can add more users later under Settings > Users."
      : "No account exists yet. For safety the first administrator can only be created on the server itself: open https://localhost:" + state.port + " in a browser on the EFD server. After that, an Admin adds other users under Settings > Users.")
    : "Need an account? Ask an EFD Admin to add you under Settings > Users.";
  $("authPass2Row").classList.toggle("hidden", !setup);
  $("authPass").autocomplete = setup ? "new-password" : "current-password";
  $("authBtn").textContent = setup ? "Create administrator" : "Sign in";
  $("authForm").onsubmit = async (e) => {
    e.preventDefault();
    $("authError").textContent = "";
    if (setup && $("authPass").value !== $("authPass2").value) { $("authError").textContent = "Passwords do not match."; return; }
    try {
      const body = { username: $("authUser").value, password: $("authPass").value };
      const r = await api("POST", setup ? "/api/auth/setup" : "/api/auth/login", body);
      state.user = r.username || body.username; state.csrf = r.csrf;
      try { const me = await api("GET", "/api/auth/me"); state.role = me.role || "Admin"; state.csrf = me.csrf || state.csrf; state.user = me.username || state.user; } catch { state.role = "Admin"; }
      $("authPass").value = ""; $("authPass2").value = "";
      showShell();
    } catch (err) { $("authError").textContent = err.message; }
  };
}

function showShell() {
  $("auth").classList.add("hidden");
  $("shell").classList.remove("hidden");
  $("who").textContent = state.user + (isViewer() ? " (Viewer, read-only)" : "");
  document.body.classList.toggle("viewer", isViewer());
  let back = null;
  try { back = JSON.parse(sessionStorage.getItem("efd-view") || "null"); sessionStorage.removeItem("efd-view"); } catch { }
  if (back && typeof back.view === "string" && /^[a-zA-Z]{2,20}$/.test(back.view)) go(back.view, back.arg ?? undefined); else go(state.view);
  clearInterval(state.timer);
  state.changeV = null; state.lastFull = Date.now();
  state.timer = setInterval(poll, 1000);
  if (!state.buildTimer) state.buildTimer = setInterval(checkBuild, 10000);
  startStream();
}

// Live sync: ask the server every second whether anything changed (agent check-in, new report, web event,
// finished action). Only then redraw the page, keeping the scroll position and what is open (applications list,
// details pane). A full redraw also happens every 30 seconds so online/offline status stays right.
const LIVE_VIEWS = ["overview", "breakdown", "endpoints", "endpoint", "remediation", "jobs", "audit", "findings", "siem", "siemAlerts", "owasp", "assessment", "quarantine", "assessReport"];
async function poll(force) {
  if (state.polling || document.hidden) return;
  // While the live stream is connected it triggers redraws instantly; the 1 s poll then only runs every 5 s as a safety net.
  if (!force && state.streamOk && Date.now() - state.lastPoll < 5000) return;
  state.lastPoll = Date.now();
  state.polling = true;
  try {
    const c = await api("GET", "/api/changes");
    const changed = state.changeV !== null && c.v !== state.changeV;
    state.changeV = c.v;
    if (!changed && Date.now() - state.lastFull < 30000) return;
    const anySelected = state.activeSel && state.activeSel.selected.size > 0;
    const act = document.activeElement;
    const typing = act && $("main").contains(act) && ["INPUT", "SELECT", "TEXTAREA"].includes(act.tagName);
    if (!$("dlg").open && !state.sub && !anySelected && !typing && !state.graphBusy && LIVE_VIEWS.includes(state.view)) await render(true);
    else await topStats();
    state.lastFull = Date.now();
  } catch { /* offline for a moment: try again next second */ }
  finally { state.polling = false; }
}

// Updates without reinstalling: the server reports a build id (program build time + the page files). When the
// console is updated (new installer run by Updates > Admin Console, or revised page files), every open page
// notices within 10 seconds and reloads itself, keeping the page you were on.
async function checkBuild() {
  if (state.reloading) return;
  try {
    const st = await api("GET", "/api/auth/state");
    if (!st.build || !state.build) { state.build = state.build || st.build || ""; return; }
    if (st.build === state.build) return;
    state.reloading = true;
    const typing = document.activeElement && ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName);
    document.body.append(h("div", { class: "upd-banner" }, "EFD Admin Console was updated" + (st.version && st.version !== state.version ? " to " + st.version : "") + ". Loading the new version..."));
    try { sessionStorage.setItem("efd-view", JSON.stringify({ view: state.view, arg: state.arg ?? null })); } catch { }
    setTimeout(() => location.reload(), typing || $("dlg").open ? 8000 : 1500);
  } catch { /* server restarting during an update: try again in 10 s */ }
}

// Zero-delay push: the server streams a message the moment anything changes (Server-Sent Events). Ransomware,
// YARA and Critical/High detections also raise a red banner and a toast right away. Polling stays as a fallback.
const ALERT_KIND = { ransomware: "Ransomware", yara: "YARA match", vpn: "VPN client", dns: "Website", connection: "Connection", ip: "Connection", app: "Application", download: "Download" };
function startStream() {
  if (state.stream || !window.EventSource) return;
  const es = new EventSource("/api/stream");
  state.stream = es;
  es.onopen = () => { state.streamOk = true; };
  es.onerror = () => { state.streamOk = false; if (es.readyState === 2) { state.stream = null; setTimeout(() => { if (!$("shell").classList.contains("hidden")) startStream(); }, 3000); } };
  es.onmessage = (m) => {
    let d; try { d = JSON.parse(m.data); } catch { return; }
    state.streamOk = true;
    if (d.alerts && d.alerts.length && state.streamPrimed) d.alerts.forEach(liveAlert);
    if (d.siemNew != null) siemBadge(d.siemNew);
    state.streamPrimed = true;
    if (state.changeV !== null && d.v !== state.changeV) poll(true);
  };
}
function stopStream() { if (state.stream) { state.stream.close(); state.stream = null; } state.streamOk = false; state.streamPrimed = false; }
function liveAlert(x) {
  const kind = ALERT_KIND[x.kind] || x.kind;
  const box = $("liveAlert");
  state.liveAlerts = [x].concat(state.liveAlerts || []).slice(0, 50);
  box.replaceChildren(
    h("span", { class: "la-dot" }),
    h("div", { class: "grow" }, h("b", {}, "LIVE " + x.severity + " - " + kind + " on " + (x.hostname || "endpoint")),
      h("div", { class: "small" }, (x.verdict || "") + (x.target ? ": " + x.target : ""))),
    h("button", { class: "ghost", onclick: () => { box.classList.add("hidden"); go("endpoint", x.agent_id); } }, "Open endpoint"),
    h("button", { class: "ghost", onclick: () => box.classList.add("hidden") }, "Dismiss"));
  box.classList.remove("hidden");
  toast(x.severity + " " + kind + " on " + (x.hostname || "endpoint") + ": " + (x.verdict || ""), true);
}

// Delete web & app protection events (false alarms such as the decoy alerts of an older agent build). Audited.
function deleteWebEvents(list) {
  const reason = h("input", { maxlength: "300", placeholder: "e.g. false alarm from agent build of 2026-12-13" });
  dialog(list.length === 1 ? "Delete this event?" : "Delete " + list.length + " events?", [
    h("p", { class: "muted small" }, "The events are removed from the console only; nothing changes on the endpoint. Each deletion is written to the audit log."),
    h("label", {}, "Reason (optional, kept in the audit log)", reason)],
    list.length === 1 ? "Delete event" : "Delete " + list.length + " events", async () => {
      const r = await api("POST", "/api/web-events/delete", { ids: list.map((x) => x.id || x.eventId), reason: reason.value });
      toast(r.deleted + " event(s) deleted"); closeDetails(); render(true);
    }, true);
}

// ------------------------------------------------------------ navigation

function go(view, arg) {
  if (view !== state.view || arg !== state.arg) { state.ui.showApps = false; state.ui.appFilter = ""; state.ui.graphFull = false; document.body.classList.remove("kg-fullscreen"); }
  state.view = view; state.sub = false; state.arg = arg; state.activeSel = null;
  state.findingsNode = null;
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === ({ breakdown: "overview", endpoint: "endpoints", assessReport: "assessment" }[view] || view)));
  closeDetails();
  render(false);
}

async function render(quiet) {
  const views = { overview, breakdown, endpoints, endpoint: endpointPage, remediation, findings, jobs, enroll, installer, updates, audit, settings, guide,
    siem: siemView, siemAlerts, siemRules, owasp: owaspView, assessment: assessmentView, quarantine: quarantineView, assessReport: assessmentReportView };
  const view = state.view, arg = state.arg, main = $("main"), cacheKey = view + "|" + (arg ?? "");
  // Zero delay on click: show the page at once (its last view, or its title while it loads for the first time),
  // then swap in the fresh page as soon as the data is back. Pages with one-time secrets are never cached.
  if (!quiet) {
    const cached = NO_VIEW_CACHE.includes(view) ? null : viewCache.get(cacheKey);
    const title = (document.querySelector('#nav a[data-view="' + view + '"]') || {}).textContent;
    const instant = cached || h("div", {}, h("h1", {}, (title || "").replace(/\s+\d+$/, "").trim() || "Loading"), h("div", { class: "loading-bar" }));
    pinPageHead(instant);
    main.replaceChildren(instant);
    main.scrollTop = 0;
  }
  if (!quiet) main.classList.add("refreshing");
  try {
    topStats();
    const keep = main.scrollTop;
    const node = await (views[view] || overview)(state.arg);
    if (node && view === state.view && arg === state.arg) {
      if (!NO_VIEW_CACHE.includes(view)) { viewCache.delete(cacheKey); viewCache.set(cacheKey, node); if (viewCache.size > 24) viewCache.delete(viewCache.keys().next().value); }
      pinPageHead(node);
      if (quiet && keep > 90) node.querySelectorAll(".sticky-summary, .page-head").forEach((x) => x.classList.add("compact"));
      main.replaceChildren(node);
      main.scrollTop = quiet ? keep : 0;
      if (quiet) main.dispatchEvent(new Event("scroll"));
    }
  } catch (err) {
    if (!quiet && view === state.view) $("main").replaceChildren(h("div", { class: "error" }, err.message));
  } finally {
    if (view === state.view) main.classList.remove("refreshing");
  }
}
const viewCache = new Map();
const NO_VIEW_CACHE = ["enroll"];

async function topStats() {
  const o = await api("GET", "/api/overview");
  $("topStats").replaceChildren(
    h("span", {}, "Endpoints", h("b", {}, o.total)),
    h("span", {}, "Online", h("b", {}, o.online)),
    h("span", { class: "click", onclick: () => go("breakdown", "Critical") }, sev("Critical"), h("b", {}, o.critical)),
    h("span", { class: "click", onclick: () => go("breakdown", "High") }, sev("High"), h("b", {}, o.high)),
    h("span", {}, "Scans running", h("b", {}, o.openJobs)),
    h("span", { class: "click", onclick: () => go("siemAlerts") }, "SIEM alerts", h("b", { class: state.siemNew ? "c-crit" : null }, state.siemNew || 0)));
  return o;
}

function closeDetails() { $("details").classList.add("hidden"); $("details").replaceChildren(); }
function showDetails(...nodes) {
  $("details").replaceChildren(h("div", { class: "row end" }, h("button", { class: "ghost", onclick: closeDetails }, "Close")), ...nodes.flat().filter((n) => n != null && n !== false));
  $("details").classList.remove("hidden");
}

// ------------------------------------------------------------ views

// Some reports carry the literal text "null" (a JSON null written into a CSV cell); show those fields as empty.
function cleanNulls(o) {
  const r = Object.assign({}, o);
  for (const [k, v] of Object.entries(r)) if (typeof v === "string" && /^\s*(null|undefined)\s*$/i.test(v)) r[k] = "";
  return r;
}

function findingParts(counts) {
  return SEVS.map((s) => ({ key: s, label: s, value: Number(counts[s] || 0), color: SEV_COLOR[s] }));
}
function verdictParts(o) {
  return [
    { key: "Critical", label: "Critical", value: o.critical, color: SEV_COLOR.Critical },
    { key: "High", label: "High", value: o.high, color: SEV_COLOR.High },
    { key: "Medium", label: "Medium", value: o.medium, color: SEV_COLOR.Medium },
    { key: "Low", label: "Low", value: o.low, color: SEV_COLOR.Low },
    { key: "Clean", label: "Clean", value: o.clean, color: SEV_COLOR.Clean },
  ];
}

async function overview() {
  const o = await api("GET", "/api/overview");
  const tile = (n, l, cls, onclick, hint) => h("div", { class: "tile" + (onclick ? " click" : ""), onclick, title: hint || null, role: onclick ? "button" : null, tabindex: onclick ? "0" : null },
    h("div", { class: "n " + (cls || "") }, n), h("div", { class: "l" }, l));
  const pick = (s) => go("breakdown", s);
  return h("div", {},
    h("h1", {}, "Overview"),
    stickySummary(h("div", { class: "tiles" },
      tile(o.total, "Endpoints enrolled", null, () => go("endpoints")), tile(o.online, "Online now", null, () => go("endpoints")),
      tile(o.critical, "Critical verdict", "c-crit", () => pick("Critical"), "Show the breakdown and critical findings"),
      tile(o.high, "High verdict", "c-high", () => pick("High"), "Show the breakdown and high findings"),
      tile(o.medium, "Medium verdict", "c-med", () => pick("Medium"), "Show the breakdown and medium findings"),
      tile(o.clean + o.low, "Clean or low", "c-low", () => pick("Low"), "Show the breakdown and low findings"),
      tile(o.openJobs, "Scans queued or running", null, () => go("jobs"))),
    h("div", { class: "row charts" },
      donut("Findings by severity", findingParts(o.findingCounts || {}), { unit: "findings", onPick: pick }),
      donut("Endpoints by verdict", verdictParts(o), { unit: "endpoints", onPick: (k) => pick(k === "Clean" ? "Low" : k) }))),
    h("h2", {}, "Latest critical and high findings"),
    findingsTable([
      ["Severity", (f) => sev(f.severity)], ["Endpoint", (f) => f.hostname], ["Module", (f) => f.module],
      ["Indicator", (f) => f.indicator, "wrap"], ["Received", (f) => when(f.received)]],
      o.recentFindings, { title: "EFD - Latest critical and high findings", filter: "Latest critical and high findings" }));
}

// Opened from an overview tile or a donut slice: charts plus the matching findings and endpoints.
async function breakdown(level) {
  level = SEVS.includes(level) ? level : "Critical";
  const o = await api("GET", "/api/overview");
  const only = { Critical: "only-critical", High: "only-high", Medium: "only-medium", Low: "only-low", Info: "only-info" }[level];
  const rows = await api("GET", "/api/findings?severity=" + only + "&q=");
  const agents = await api("GET", "/api/agents");
  const v = level.toUpperCase();
  const hosts = agents.filter((a) => (level === "Low" ? ["LOW", "NONE"].includes(a.last_verdict) : a.last_verdict === v));
  const pick = (s) => go("breakdown", s === "Clean" ? "Low" : s);
  return h("div", {},
    h("div", { class: "row" }, h("h1", { class: "grow" }, "Breakdown: ", sev(level)),
      h("div", { class: "seg-buttons" }, SEVS.map((s) =>
        h("button", { class: s === level ? "primary" : null, onclick: () => pick(s) }, s))),
      h("button", { onclick: () => go("overview") }, "Back to overview")),
    stickySummary(h("div", { class: "row charts" },
      donut("Findings by severity", findingParts(o.findingCounts || {}), { unit: "findings", onPick: pick, active: level }),
      donut("Endpoints by verdict", verdictParts(o), { unit: "endpoints", onPick: pick, active: level === "Low" ? "Low" : level }))),
    h("h2", {}, level + " findings (" + rows.length + ")"),
    findingsTable([["Severity", (f) => sev(f.severity)], ["Endpoint", (f) => f.hostname], ["Module", (f) => f.module],
      ["Category", (f) => f.category], ["Indicator", (f) => f.indicator, "wrap"], ["Received", (f) => when(f.received)]],
      rows, { title: "EFD - " + level + " findings", filter: level + " findings, latest report of each endpoint", empty: "No " + level.toLowerCase() + " findings in the latest reports." }),
    h("h2", {}, "Endpoints with a " + (level === "Low" ? "low or clean" : level.toLowerCase()) + " verdict (" + hosts.length + ")"),
    table([["Status", online], ["Endpoint", name], ["Verdict", (a) => verdict(a.last_verdict)], ["User", (a) => a.username], ["Last report", (a) => when(a.last_report)]],
      hosts, (a) => endpointDetails(a.id)));
}

async function endpoints() {
  const list = await api("GET", "/api/agents");
  const removed = await api("GET", "/api/agents/removed");
  const removedBox = h("div", { class: "hidden" },
    h("h2", {}, "Removed endpoints (" + removed.length + ")"),
    h("p", { class: "muted small" }, "These endpoints were removed (their agent key is revoked) but their reports are still kept. Delete one to erase it and all its data."),
    table([["Endpoint", name], ["Last verdict", (a) => verdict(a.last_verdict)], ["IP", (a) => ipChips(a.ip)], ["Last seen", (a) => when(a.last_seen)],
      ["", (a) => h("button", { class: "danger", onclick: (e) => { e.stopPropagation(); deleteEndpoint(a, () => render(false)); } }, "Delete")]], removed));
  return h("div", {},
    h("div", { class: "row" }, h("h1", { class: "grow" }, "Endpoints"),
      removed.length ? h("button", { onclick: () => removedBox.classList.toggle("hidden") }, "Removed endpoints (" + removed.length + ")") : null,
      h("button", { class: "primary", onclick: () => go("enroll") }, "Add endpoints")),
    await threatGraphCard(),
    h("h2", {}, "All endpoints (" + list.length + ")"),
    table([
      ["Status", online], ["Endpoint", name], ["Device", deviceKind], ["Verdict", (a) => verdict(a.last_verdict)], ["User", (a) => a.username],
      ["OS", (a) => a.os], ["IP addresses", (a) => ipChips(a.ip)], ["Defender", (a) => a.defender], ["Agent", (a) => a.efd_version],
      ["Signatures", (a) => a.sig_version || h("span", { class: "muted" }, "none")], ["Last seen", (a) => when(a.last_seen)],
      ["", (a) => h("div", { class: "row nowrap" },
        h("button", { class: "small-btn", title: "Remediation report", onclick: (e) => { e.stopPropagation(); go("remediation", a.id); } }, "Remediate"),
        h("button", { class: "small-btn danger", title: "Remove or delete this endpoint", onclick: (e) => { e.stopPropagation(); removeEndpoint(a); } }, "Delete"))]],
      list, (a) => go("endpoint", a.id)),
    removedBox);
}

// Laptop / Desktop / Server / Virtual machine from the agent's detection, with a small line icon.
function deviceKind(a) {
  const t = (a.device_type || "").toLowerCase();
  const kind = t.startsWith("laptop/") ? "" : t.startsWith("laptop") ? "Laptop" : t.startsWith("desktop") ? "Desktop" : t.startsWith("server") ? "Server" : t.startsWith("virtual") ? "Virtual machine" : "";
  if (!kind) return h("span", { class: "muted", title: a.device_type || "Reported with the next inventory (within 6 hours of the agent update)" }, a.device_type ? "Laptop or desktop" : "-");
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("width", "16"); svg.setAttribute("height", "16"); svg.setAttribute("class", "dev-ico");
  const p = document.createElementNS(ns, "path");
  p.setAttribute("d", kind === "Laptop" ? "M5,6 H19 V15 H5 Z M3,18 H21" : kind === "Desktop" ? "M3,4 H21 V15 H3 Z M9,20 H15 M12,15 V20" : kind === "Server" ? "M5,3 H19 V9 H5 Z M5,11 H19 V17 H5 Z M8,6 H9 M8,14 H9 M9,20 H15" : "M4,5 H20 V16 H4 Z M8,9 L11,12 L8,15 M13,15 H16");
  p.setAttribute("fill", "none"); p.setAttribute("stroke", "currentColor"); p.setAttribute("stroke-width", "1.6"); p.setAttribute("stroke-linecap", "round"); p.setAttribute("stroke-linejoin", "round");
  svg.append(p);
  return h("span", { class: "dev-kind", title: a.device_type }, svg, " " + kind);
}

// Endpoint page: facts laid out horizontally across the page, IP addresses as chips, then reports, scans and actions.
async function endpointPage(id) {
  const d = await api("GET", "/api/agents/" + encodeURIComponent(id));
  const a = d.agent;
  const fact = (label, value, wide) => h("div", { class: "fact" + (wide ? " wide" : "") }, h("div", { class: "fl" }, label), h("div", { class: "fv" }, value));
  const head = stickySummary(
    h("div", { class: "row" }, h("h1", { class: "grow" }, name(a), a.isolated ? h("span", { class: "pill st-open" }, " ISOLATED ") : null),
      h("button", { class: "primary admin-only", onclick: () => runScan(a) }, "Run scan"),
      h("button", { onclick: () => go("remediation", a.id) }, "Remediation report"),
      h("button", { onclick: () => labelEndpoint(a) }, "Label"),
      h("button", { class: "danger", onclick: () => removeEndpoint(a) }, "Remove or delete"),
      h("button", { class: "ghost", onclick: () => go("endpoints") }, "Back to endpoints")),
    respondPanel(a));
  head.classList.add("ep-head");
  return h("div", {},
    head,
    h("div", { class: "facts card" },
      fact("Status", online(a)), fact("Verdict", verdict(a.last_verdict)), fact("User", a.username || ""),
      fact("Operating system", a.os || ""), fact("EFD version", a.efd_version || ""), fact("Signatures", a.sig_version || "none"),
      fact("Defender", a.defender || ""), fact("Enrolled", when(a.enrolled)), fact("Last seen", when(a.last_seen)), fact("Last report", when(a.last_report)),
      fact("Network", a.isolated ? h("b", { class: "c-crit" }, "Isolated (only this console can reach it)") : "Normal"),
      fact("USB auto-scan", policyOf(a).usbScan ? "On" : "Off"), fact("Scheduled scan", scheduleText(policyOf(a))),
      fact("Web & app protection", webGuardText(a)),
      fact("IP addresses", ipChips(a.ip), true)),
    webEventsSection(a, d.webEvents || []),
    inventorySection(d.inventory, d.inventoryAt),
    h("h2", {}, "Reports"),
    d.reports.length ? table([
      ["Verdict", (r) => verdict(r.verdict)], ["Kind", (r) => r.kind + (r.source === "remote" ? " (remote)" : "")],
      ["Critical", (r) => r.critical], ["High", (r) => r.high], ["Medium", (r) => r.medium], ["Low", (r) => r.low],
      ["Received", (r) => when(r.received)], ["Folder", (r) => h("code", {}, r.folder || ""), "wrap"]],
      d.reports, (r) => reportView(r.id)) : h("p", { class: "muted" }, "No reports yet."),
    h("h2", {}, "Remediation actions taken on the endpoint"),
    d.actions && d.actions.length ? actionsTable(d.actions) : h("p", { class: "muted" }, "No containment actions reported yet. Actions taken in the EFD Dashboard (stop process, quarantine a file or a detection, repair or delete a quarantined detection, block IP, dismissed detections) appear here within a few seconds."),
    h("h2", {}, "Scans and response actions"),
    d.jobs.length ? jobsTable(d.jobs) : h("p", { class: "muted" }, "No scans or actions requested yet."));
}

function webGuardOf(a) { try { return a.webguard ? JSON.parse(a.webguard) : null; } catch { return null; } }
function blockingOn(w) { return w && w.enabled !== false && (w.blockMalicious !== false || w.blockAdult !== false || w.killMalware !== false || w.blockAnonymizers || (w.downloads || "malicious") !== "off"); }
function webGuardText(a) {
  const w = webGuardOf(a);
  if (!w) return h("span", { class: "muted" }, "Not reported yet");
  if (w.enabled === false) return h("span", { class: "c-high" }, "Off");
  const b = w.blocking || {};
  const checked = (w.domainsChecked || 0) + (w.appsChecked || 0) + (w.connectionsChecked || 0) + (w.downloadsChecked || 0);
  return h("span", {}, h("b", { class: "ok" }, blockingOn(w) ? "On, blocking" : "On, detect only"),
    h("span", { class: "muted small" }, " (" + checked + " checked, " + (w.unsafe || 0) + " unsafe, " + (w.blocked || 0) + " blocked" +
      (b.websitesBlocked ? ", " + b.websitesBlocked.toLocaleString() + " websites on the block list" : "") + ")"),
    b.error ? h("div", { class: "c-high small" }, b.error) : null);
}

// Web & app protection: what the EFD Agent flagged while the user browsed or started programs (reputation checks only).
function webEventsSection(a, rows) {
  const filt = h("select", {}, h("option", { value: "all" }, "All events"), h("option", { value: "hi" }, "Critical and High only"));
  const holder = h("div", {});
  const draw = () => {
    const list = filt.value === "hi" ? rows.filter((x) => ["Critical", "High"].includes(x.severity)) : rows;
    holder.replaceChildren(list.length ? table([["Time", (x) => when(x.time)], ["Severity", (x) => sev(x.severity)], ["Kind", (x) => (ALERT_KIND[x.kind] || x.kind)],
      ["Action", (x) => /^Blocked:/.test(x.verdict || "") ? h("span", { class: "pill st-done" }, "Blocked") : h("span", { class: "pill" }, "Detected")],
      ["Target", (x) => x.target, "wrap"], ["Verdict", (x) => x.verdict, "wrap"], ["Process", (x) => x.process, "wrap"]], list.slice(0, 200),
      (x) => showThreat({ key: "w" + x.id, eventId: x.id, agentId: a.id, hostname: a.hostname, source: "web", type: x.kind === "app" || x.kind === "vpn" ? "app" : x.kind === "ransomware" || x.kind === "yara" ? "file" : x.kind === "dns" ? (/onion|tor/i.test(x.target + x.verdict) ? "darkweb" : "browser") : x.kind === "download" ? "file" : "network",
        severity: x.severity, title: x.target, category: x.verdict, path: x.process, evidence: x.detail, time: x.time }))
      : h("p", { class: "muted" }, "Nothing flagged or blocked. The EFD Agent checks every website the endpoint looks up, every outgoing connection, every program that starts and every new download against the local threat intel (IOC domains and IPs, Tor and .onion, known-bad file hashes) and, when blocking is on, the adult-site list. VPN clients (when the VPN policy is on), ransomware behaviour and YARA matches on new files are reported too. Blocked and flagged items appear here within about a second."));
  };
  filt.onchange = draw; draw();
  const shownRows = () => filt.value === "hi" ? rows.filter((x) => ["Critical", "High"].includes(x.severity)) : rows;
  return h("div", {},
    h("div", { class: "row" }, h("h2", { class: "grow" }, "Web & app protection (" + rows.length + ")"),
      rows.length && !isViewer() ? h("button", { class: "danger", onclick: () => deleteWebEvents(shownRows()) }, "Delete listed events") : null, filt),
    holder);
}
function endpointDetails(id) { go("endpoint", id); }

// OS version, device type, browsers and installed applications reported by the EFD Agent (read on the endpoint).
function inventorySection(inv, at) {
  if (!inv) return h("div", {}, h("h2", {}, "Device inventory"),
    h("p", { class: "muted" }, "Not reported yet. EFD Agent 3.5.0 and later send the exact OS version, device type, browsers and installed applications with its first check-in and every 6 hours."));
  const os = inv.os || {};
  const browsers = inv.browsers || [];
  const software = inv.software || [];
  const fact = (label, value, wide) => h("div", { class: "fact" + (wide ? " wide" : "") }, h("div", { class: "fl" }, label), h("div", { class: "fv" }, value));
  const q = h("input", { placeholder: "Filter applications (name or publisher)", class: "grow", value: state.ui.appFilter || "" });
  const holder = h("div", {});
  const draw = () => {
    const t = q.value.trim().toLowerCase();
    const rows = software.filter((x) => !t || (x.name || "").toLowerCase().includes(t) || (x.publisher || "").toLowerCase().includes(t));
    holder.replaceChildren(table([["Application", (x) => x.name, "wrap"], ["Version", (x) => x.version], ["Publisher", (x) => x.publisher, "wrap"],
      ["Installed", (x) => x.installDate], ["Scope", (x) => x.scope]], rows.slice(0, 500)),
      rows.length > 500 ? h("p", { class: "muted small" }, "First 500 of " + rows.length + " applications; filter to narrow the list.") : null);
  };
  q.oninput = () => { state.ui.appFilter = q.value; draw(); }; draw();
  const swBox = h("div", { class: state.ui.showApps ? "apps-box" : "apps-box hidden" }, h("div", { class: "row" }, q), holder);
  return h("div", {},
    h("h2", {}, "Device inventory"),
    h("div", { class: "facts card" },
      fact("Operating system", os.full || os.name || os.description || ""), fact("Edition", os.edition || ""), fact("Architecture", os.arch || ""),
      fact("Device type", inv.deviceType || ""), fact("Applications", String(inv.softwareCount != null ? inv.softwareCount : software.length)),
      fact("Reported", when(at || inv.collectedUtc))),
    h("h3", {}, "Browsers (" + browsers.length + ")"),
    browsers.length ? table([["Browser", (b) => b.name], ["Version", (b) => b.version], ["Found in", (b) => b.source], ["Path", (b) => h("code", {}, b.path || ""), "wrap"]], browsers)
      : h("p", { class: "muted" }, "No browsers found."),
    h("div", { class: "row" }, h("h3", { class: "grow" }, "Installed applications (" + software.length + ")"),
      h("button", { onclick: (e) => { state.ui.showApps = !state.ui.showApps; swBox.classList.toggle("hidden", !state.ui.showApps); e.target.textContent = state.ui.showApps ? "Hide applications" : "Show applications"; } }, state.ui.showApps ? "Hide applications" : "Show applications")),
    swBox);
}

function actionsTable(rows, withHost) {
  return table([["Time", (x) => x.time ? new Date(x.time).toLocaleString() : ""], withHost ? ["Endpoint", (x) => x.hostname] : null, ["User", (x) => x.user],
    ["Action", (x) => x.label || x.action], ["Target", (x) => x.target, "wrap"], ["Detail", (x) => x.detail, "wrap"],
    ["Result", (x) => h("span", { class: String(x.result || "").startsWith("OK") ? "ok" : "c-crit" }, x.result || "")]].filter(Boolean), rows,
    withHost ? (x) => go("remediation", x.agent_id) : null);
}

function runScan(a) {
  const kind = h("select", {},
    h("option", { value: "quick" }, "Quick: darkweb checks plus heuristics (a few minutes)"),
    h("option", { value: "darkweb" }, "Darkweb checks only"),
    h("option", { value: "malware" }, "Malware scan (Defender quick scan, YARA, hashes)"),
    h("option", { value: "full" }, "Full triage plus malware scan (long)"),
    h("option", { value: "threats" }, "Threat hunt: botnet/C2 beaconing, ransomware, crypto miners and wallets, AI/LLM tools (about 2 minutes)"),
    h("option", { value: "assess" }, "Vulnerability assessment: patches, hardening, exposed services, accounts, logging (OWASP Top 10, read-only)"));
  const confirm = h("input", { placeholder: a.hostname, autocomplete: "off" });
  dialog("Run a scan on " + a.hostname, [
    h("p", { class: "muted" }, "The scan is read-only: it collects evidence and reports findings. It does not delete or quarantine anything on the endpoint."),
    h("label", {}, "Scan type", kind),
    h("p", { class: "muted small" }, "Scope: the malware scan examines the default system and user folders plus running processes. To scan only one folder or drive, use the EFD Dashboard on the endpoint (Malware Scan > Scan folder)."),
    h("label", {}, "Type the hostname to confirm", confirm)],
    "Queue scan", async () => {
      await api("POST", "/api/agents/" + encodeURIComponent(a.id) + "/jobs", { kind: kind.value, confirm: confirm.value });
      toast("Scan queued for " + a.hostname); render(true);
    });
}

function labelEndpoint(a) {
  const inp = h("input", { maxlength: "80", value: a.label || "", placeholder: "e.g. Finance laptop" });
  dialog("Label " + a.hostname, [h("label", {}, "Label", inp)], "Save", async () => {
    await api("POST", "/api/agents/" + encodeURIComponent(a.id) + "/label", { label: inp.value });
    render(true);
  });
}

// Two choices, both confirmed by typing the hostname:
//  Remove = revoke the agent key, keep the history.  Delete = erase the endpoint and all its data.
function removeEndpoint(a) {
  const mode = h("div", { class: "choice" },
    h("label", { class: "inline" }, h("input", { type: "radio", name: "rm", value: "remove", checked: true }),
      h("span", {}, h("b", {}, "Remove (revoke)"), h("br"), h("span", { class: "muted small" }, "The agent can no longer report. Reports and findings are kept and can be deleted later."))),
    h("label", { class: "inline" }, h("input", { type: "radio", name: "rm", value: "delete" }),
      h("span", {}, h("b", {}, "Delete permanently"), h("br"), h("span", { class: "muted small" }, "Erases the endpoint with all its reports, findings, scans and remediation actions. This cannot be undone."))));
  const confirm = h("input", { placeholder: a.hostname, autocomplete: "off" });
  const reason = h("input", { maxlength: "300", placeholder: "e.g. laptop retired, reinstalled, duplicate" });
  dialog("Remove or delete " + a.hostname + "?", [
    h("p", {}, "Do you want to remove or delete the endpoint ", h("b", {}, a.hostname), a.ip ? " (" + a.ip + ")" : "", " from the console?"),
    mode,
    h("label", {}, "Reason (optional, kept in the audit log)", reason),
    h("label", {}, "Type the hostname to confirm", confirm)],
    "Confirm", async () => {
      const del = mode.querySelector("input:checked").value === "delete";
      if (del) {
        const r = await api("POST", "/api/agents/" + encodeURIComponent(a.id) + "/delete", { confirm: confirm.value, reason: reason.value });
        toast(a.hostname + " deleted (" + r.reports + " reports, " + r.findings + " findings)");
      } else {
        await api("POST", "/api/agents/" + encodeURIComponent(a.id) + "/revoke", { confirm: confirm.value });
        toast(a.hostname + " removed. Its history is under Endpoints > Removed endpoints.");
      }
      closeDetails(); go("endpoints");
    }, true);
}

function deleteEndpoint(a, done) {
  const confirm = h("input", { placeholder: a.hostname, autocomplete: "off" });
  const reason = h("input", { maxlength: "300", placeholder: "e.g. laptop retired" });
  dialog("Delete " + a.hostname + " permanently?", [
    h("p", {}, "This erases ", h("b", {}, a.hostname), " with all its reports, findings, scans and remediation actions. It cannot be undone. The deletion is written to the audit log."),
    h("label", {}, "Reason (optional)", reason),
    h("label", {}, "Type the hostname to confirm", confirm)],
    "Delete permanently", async () => {
      const r = await api("POST", "/api/agents/" + encodeURIComponent(a.id) + "/delete", { confirm: confirm.value, reason: reason.value });
      toast(a.hostname + " deleted (" + r.reports + " reports, " + r.findings + " findings)");
      if (done) done();
    }, true);
}

// ------------------------------------------------------------ remediation and recommendations

async function remediation(agentId) {
  if (agentId) return remediationEndpoint(agentId);
  const d = await api("GET", "/api/remediation");
  const tot = (k) => d.endpoints.reduce((s, e) => s + e[k], 0);
  return h("div", {},
    h("h1", {}, "Remediation"),
    h("p", { class: "muted" }, "Recommendations are built from each endpoint's latest findings and matched against the containment actions taken on the endpoint in the EFD Dashboard, which the agent sends to the console. Open an endpoint for its full remediation report."),
    h("div", { class: "tiles" },
      h("div", { class: "tile" }, h("div", { class: "n c-crit" }, tot("open")), h("div", { class: "l" }, "Open recommendations")),
      h("div", { class: "tile" }, h("div", { class: "n c-high" }, tot("contained")), h("div", { class: "l" }, "Contained")),
      h("div", { class: "tile" }, h("div", { class: "n c-low" }, tot("done")), h("div", { class: "l" }, "Done or dismissed")),
      h("div", { class: "tile" }, h("div", { class: "n" }, d.recent.length), h("div", { class: "l" }, "Recent actions"))),
    table([["Endpoint", (e) => name(e.agent)], ["Verdict", (e) => verdict(e.agent.last_verdict)], ["IP addresses", (e) => ipChips(e.agent.ip)],
      ["Open", (e) => h("b", { class: e.open ? "c-crit" : "muted" }, e.open)], ["Contained", (e) => e.contained], ["Done", (e) => e.done],
      ["Actions", (e) => e.actions], ["Last report", (e) => when(e.agent.last_report)]], d.endpoints, (e) => go("remediation", e.agent.id)),
    h("h2", {}, "Latest actions across all endpoints"),
    d.recent.length ? actionsTable(d.recent, true) : h("p", { class: "muted" }, "No actions reported yet."));
}

async function remediationEndpoint(id) {
  const d = await api("GET", "/api/agents/" + encodeURIComponent(id) + "/remediation");
  const a = d.agent;
  const stSel = h("select", {}, ["All", "Open", "Contained", "Done"].map((s) => h("option", { value: s }, s)));
  const holder = h("div", {});
  const draw = () => holder.replaceChildren(table([["Priority", (r) => sev(r.priority)], ["Status", (r) => statusPill(r.status)],
    ["Category", (r) => r.category], ["Finding", (r) => r.finding, "wrap"], ["Recommended action", (r) => r.recommended, "wrap"],
    ["Containment", (r) => r.evidence || h("span", { class: "muted" }, "none yet"), "wrap"]],
    d.plan.filter((r) => stSel.value === "All" || r.status === stSel.value)));
  stSel.onchange = draw; draw();
  const base = "/api/agents/" + encodeURIComponent(id) + "/remediation/";
  return h("div", {},
    h("div", { class: "row" }, h("h1", { class: "grow" }, "Remediation report: " + name(a)),
      h("button", { class: "primary glow", onclick: () => askCaseDetails("").then((cd) => cd && downloadPdf("GET", base + "pdf" + caseQuery(cd), undefined, "EFD_Remediation.pdf")).catch((e) => toast(e.message, true)) }, "Export PDF"),
      h("button", { class: "glow", onclick: () => downloadPdf("GET", base + "xlsx", undefined, "EFD_Remediation.xlsx").catch((e) => toast(e.message, true)) }, "Export Excel"),
      h("button", { onclick: () => go("endpoint", id) }, "Open endpoint"),
      h("button", { class: "ghost", onclick: () => go("remediation") }, "All endpoints")),
    h("div", { class: "facts card" },
      h("div", { class: "fact" }, h("div", { class: "fl" }, "Verdict"), h("div", { class: "fv" }, verdict(a.last_verdict))),
      h("div", { class: "fact" }, h("div", { class: "fl" }, "Open"), h("div", { class: "fv c-crit" }, h("b", {}, d.open))),
      h("div", { class: "fact" }, h("div", { class: "fl" }, "Contained"), h("div", { class: "fv" }, h("b", {}, d.contained))),
      h("div", { class: "fact" }, h("div", { class: "fl" }, "Done"), h("div", { class: "fv ok" }, h("b", {}, d.done))),
      h("div", { class: "fact" }, h("div", { class: "fl" }, "User"), h("div", { class: "fv" }, a.username || "")),
      h("div", { class: "fact wide" }, h("div", { class: "fl" }, "IP addresses"), h("div", { class: "fv" }, ipChips(a.ip)))),
    h("div", { class: "card" }, h("h2", {}, "Recommendations for this endpoint"),
      h("ol", { class: "advice" }, d.general.map((g) => h("li", {}, g)))),
    h("div", { class: "row" }, h("h2", { class: "grow" }, "Findings and recommended actions (" + d.plan.length + ")"), stSel),
    holder,
    h("h2", {}, "Actions taken on the endpoint (" + d.actions.length + ")"),
    d.actions.length ? actionsTable(d.actions) : h("p", { class: "muted" }, "No containment actions reported yet. They are taken in the EFD Dashboard on the endpoint and sent by the agent at its next check-in."));
}
async function reportView(id) {
  const d = await api("GET", "/api/reports/" + id);
  const r = d.report;
  const sevFilter = h("select", {}, ["All"].concat(SEVS).map((s) => h("option", { value: s }, s)));
  const holder = h("div", {});
  const draw = () => {
    const rows = d.findings.filter((f) => sevFilter.value === "All" || f.severity === sevFilter.value)
      .map((f) => Object.assign({ hostname: r.hostname, agent_id: r.agent_id, received: r.received }, f));
    holder.replaceChildren(findingsTable([
      ["Severity", (f) => sev(f.severity)], ["Module", (f) => f.module], ["Category", (f) => f.category],
      ["Indicator", (f) => f.indicator, "wrap"], ["Confidence", (f) => confTag(f), "nowrap"], ["ATT&CK", (f) => f.technique ? f.technique.split(" ")[0] : "", "nowrap"], ["OWASP", (f) => owaspTag(f), "nowrap"], ["Path", (f) => f.path, "wrap"]],
      rows, { title: "EFD Report - " + r.hostname, filter: "Report " + id + ", " + sevFilter.value, onChanged: () => reportView(id) }));
  };
  sevFilter.onchange = draw;
  draw();
  state.sub = true;
  $("main").replaceChildren(h("div", {},
    h("div", { class: "row" }, h("h1", { class: "grow" }, "Report: " + r.hostname + " (" + r.kind + ")"),
      h("button", { class: "primary glow", onclick: () => askCaseDetails("").then((cd) => cd && downloadPdf("GET", "/api/reports/" + id + "/pdf" + caseQuery(cd), undefined, "EFD_Report.pdf")).catch((e) => toast(e.message, true)) }, "Export PDF"),
      h("button", { class: "glow", onclick: () => downloadPdf("GET", "/api/reports/" + id + "/xlsx", undefined, "EFD_Report.xlsx").catch((e) => toast(e.message, true)) }, "Export Excel"),
      h("button", { onclick: () => go("remediation", r.agent_id) }, "Remediation"),
      h("button", { onclick: () => go("endpoint", r.agent_id) }, "Back to endpoint")),
    h("div", { class: "kv card" },
      h("div", {}, "Verdict"), h("div", {}, verdict(r.verdict)),
      h("div", {}, "Counts"), h("div", {}, r.critical + " critical, " + r.high + " high, " + r.medium + " medium, " + r.low + " low"),
      h("div", {}, "Source"), h("div", {}, r.source === "remote" ? "Requested from this console" : "Run on the endpoint"),
      h("div", {}, "Collected"), h("div", {}, r.collected || ""),
      h("div", {}, "Received"), h("div", {}, when(r.received)),
      h("div", {}, "Evidence folder"), h("div", {}, h("code", {}, r.folder || ""))),
    r.summary ? h("div", { class: "codebox" }, r.summary) : null,
    h("div", { class: "row" }, h("h2", { class: "grow" }, "Findings (" + d.findings.length + ")"), sevFilter),
    holder));
}

function findingDetails(f) {
  f = cleanNulls(f);
  showDetails(
    h("div", { class: "hl-card hl-" + String(f.severity || "none").toLowerCase() },
      h("div", { class: "hl-kicker" }, "SELECTED DETECTION - " + String(f.severity || "").toUpperCase() + (f.category ? " - " + f.category : "")),
      h("div", { class: "hl-title" }, f.indicator),
      f.path ? h("div", { class: "hl-path" }, f.path) : null,
      f.id && !isViewer() ? h("div", { class: "hl-plan muted small" }, "Delete permanently will: " + drivePlanText(f)) : null),
    h("div", { class: "kv" },
      h("div", {}, "Severity"), h("div", {}, sev(f.severity)),
      h("div", {}, "Endpoint"), h("div", {}, f.hostname || ""),
      h("div", {}, "Module"), h("div", {}, f.module || ""),
      h("div", {}, "Category"), h("div", {}, f.category || ""),
      h("div", {}, "Path"), h("div", {}, h("code", {}, f.path || "")),
      h("div", {}, "Suggested action"), h("div", {}, f.action || ""),
      h("div", {}, "MITRE ATT&CK"), h("div", {}, f.technique
        ? h("a", { href: f.techniqueUrl, target: "_blank", rel: "noopener noreferrer" }, f.technique)
        : h("span", { class: "muted" }, "no mapping")),
      h("div", {}, "OWASP Top 10:2025"), h("div", {}, f.owaspLabel
        ? h("a", { href: f.owaspUrl, target: "_blank", rel: "noopener noreferrer" }, f.owaspLabel)
        : h("span", { class: "muted" }, "no mapping")),
      h("div", {}, "Recommended action"), h("div", {}, f.advice || h("span", { class: "muted" }, "Context only: no remediation needed.")),
      h("div", {}, "Confidence"), h("div", {}, f.confidence == null || f.confidence === "" ? h("span", { class: "muted" }, "not scored (older EFD module)") : confTag(f), f.signals ? h("div", { class: "muted small" }, f.signals) : null)),
    f.evidence ? h("div", {}, h("div", { class: "muted" }, "Evidence"), h("div", { class: "codebox" }, f.evidence)) : null,
    f.agent_id && !isViewer() ? respondForFinding(f) : null,
    h("p", { class: "muted small" }, "Respond runs the action on the endpoint through the EFD Agent (Admin only, audited). Containment done in the EFD Dashboard on the endpoint also comes back here and shows in the remediation report."),
    h("div", { class: "row" },
      f.agent_id ? h("button", { onclick: () => endpointDetails(f.agent_id) }, "Open endpoint") : null,
      f.id ? h("button", { class: "glow", onclick: () => exportPdf([f], "EFD Finding - " + (f.hostname || ""), "Single finding").catch((e) => toast(e.message, true)) }, "Export PDF") : null,
      f.id ? h("button", { class: "glow", onclick: () => exportXlsx([f], "EFD Finding - " + (f.hostname || ""), "Single finding").catch((e) => toast(e.message, true)) }, "Export Excel") : null,
      f.id ? h("button", { class: "danger", onclick: () => confirmDelete([f], state.view === "findings" ? () => state.reloadFindings && state.reloadFindings() : null) }, "Delete finding") : null,
      f.id && f.agent_id && !isViewer() ? h("button", { class: "danger", onclick: () => removeFromDrive([f], false, state.view === "findings" ? () => state.reloadFindings && state.reloadFindings() : null) }, "Delete permanently") : null));
}

// ------------------------------------------------------------ delete permanently (from the endpoint's drive)
// The EFD Agent removes what the finding points at: onion/tor2web URLs from browser history, the line in the hosts
// file, the DNS cache entry, or the file. The finding then leaves the console. Dashboard deletions sync back the same way.
function drivePlan(f) {
  const ind = f.indicator || "", cat = f.category || "", p = (f.path || "").toLowerCase();
  const host = ind.includes(": ") ? ind.split(": ").pop().trim().toLowerCase() : "";
  const histDb = /\\history$|places\.sqlite$/.test(p);
  if (p.endsWith("\\drivers\\etc\\hosts") || /hosts file/i.test(ind)) return "hosts";
  if (/^darkweb name resolved/i.test(ind)) return "dns";
  if (/(\.onion|tor2web)/.test(host) && (histDb || /^browser/i.test(cat) || cat === "IOC")) return "history";
  if (p.length > 3 && !histDb) return "file";
  return "record";
}
function drivePlanText(f) {
  return { hosts: "remove the line from the hosts file and flush the DNS cache (EFD's own block entries stay)",
    dns: "flush the DNS cache", history: "remove every URL with " + (f.indicator || "").split(": ").pop() + " from the browser history (the browser is closed first if it is open)",
    file: "delete the file " + f.path, record: "nothing on the drive; the finding is removed from the console" }[drivePlan(f)];
}
function removeFromDrive(list, all, onChanged) {
  if (!list.length) return toast("There are no findings to delete.", true);
  const reason = h("input", { maxlength: "300", placeholder: "e.g. remediated, darkweb history cleaned" });
  const shown = list.slice(0, 8);
  const count = (k) => list.filter((f) => drivePlan(f) === k).length;
  const hosts = [...new Set(list.map((f) => f.hostname).filter(Boolean))];
  const plan = [["history", "onion/tor2web address(es) removed from browser history"], ["hosts", "line(s) removed from the hosts file"],
    ["dns", "DNS cache entr(ies) flushed"], ["file", "file(s) deleted"], ["record", "finding(s) with nothing on the drive (console record only)"]]
    .map(([k, t]) => [count(k), t]).filter(([n]) => n > 0);
  dialog(all ? "Delete ALL " + list.length + " findings permanently?" : list.length === 1 ? "Delete this finding permanently?" : "Delete " + list.length + " findings permanently?", [
    h("ul", { class: "dellist" }, shown.map((f) => h("li", {}, sev(f.severity), " ", h("b", {}, f.indicator || "(no indicator)"),
      f.hostname ? h("span", { class: "muted" }, " on " + f.hostname) : null)),
      list.length > shown.length ? h("li", { class: "muted" }, "and " + (list.length - shown.length) + " more") : null),
    h("p", {}, "This removes them from the drive of " + (hosts.length === 1 ? hosts[0] : hosts.length + " endpoints") + ":"),
    h("ul", {}, plan.map(([n, t]) => h("li", {}, n + " " + t))),
    h("p", { class: "muted small" }, "A browser that has its history open is closed first. No copy is kept: what was removed is listed in the job result, the remediation report and the audit log. The EFD Dashboard on the endpoint shows the same detections as deleted."),
    h("label", {}, "Reason (optional, kept in the audit log)", reason),
    h("p", {}, h("b", {}, all ? "Do you want to delete all? This cannot be undone." : "Do you want to delete it? This cannot be undone."))],
    all ? "Yes, delete all" : "Yes, delete", async () => {
      const r = await api("POST", "/api/findings/remove-from-drive", { ids: list.map((f) => f.id), reason: reason.value });
      toast("Deleting " + list.length + " finding(s) on " + r.jobs.length + " endpoint(s)" + (r.skipped ? "; " + r.skipped + " on removed endpoints skipped" : ""));
      r.jobs.forEach((j) => watchJob(j.jobId, 0, onChanged));
      closeDetails();
    }, true);
  $("dlgCancel").textContent = "No";
}

async function findings() {
  const sevSel = h("select", {},
    h("option", { value: "high" }, "Critical and high"), h("option", { value: "critical" }, "Critical only"),
    h("option", { value: "only-high" }, "High only"), h("option", { value: "only-medium" }, "Medium only"),
    h("option", { value: "only-low" }, "Low only"), h("option", { value: "only-info" }, "Info only"),
    h("option", { value: "medium" }, "Medium and above"), h("option", { value: "all" }, "All"));
  const q = h("input", { placeholder: "Search indicator, path or hostname", class: "grow" });
  const owSel = owaspSelect(state.ui.findOwasp || "");
  if (state.ui.findQ) { q.value = state.ui.findQ; state.ui.findQ = ""; }
  if (state.ui.findSev) { sevSel.value = state.ui.findSev; state.ui.findSev = ""; }
  const holder = h("div", {});
  const load = async () => {
    state.ui.findOwasp = owSel.value;
    const rows = (await api("GET", "/api/findings?severity=" + sevSel.value + "&q=" + encodeURIComponent(q.value))).filter((f) => !owSel.value || f.owasp === owSel.value);
    const label = sevSel.options[sevSel.selectedIndex].textContent + (q.value ? ", search \"" + q.value + "\"" : "") + (owSel.value ? ", OWASP " + owSel.value + ":2025" : "");
    holder.replaceChildren(h("p", { class: "muted" }, rows.length + " findings from the latest report of each endpoint. Tick rows (or press Ctrl+A) to delete or export them."),
      findingsTable([["Severity", (f) => sev(f.severity)], ["Endpoint", (f) => f.hostname], ["Module", (f) => f.module],
        ["Category", (f) => f.category], ["Indicator", (f) => f.indicator, "wrap"], ["Confidence", (f) => confTag(f), "nowrap"], ["OWASP", (f) => owaspTag(f), "nowrap"], ["Received", (f) => when(f.received)]],
        rows, { title: "EFD Findings Report", filter: label, onChanged: load }));
  };
  state.reloadFindings = load;
  sevSel.onchange = load; owSel.onchange = load;
  let t; q.oninput = () => { clearTimeout(t); t = setTimeout(load, 300); };
  await load();
  return h("div", {}, h("h1", {}, "Findings"), h("div", { class: "row" }, sevSel, owSel, q), holder);
}

async function jobs() {
  const list = await api("GET", "/api/jobs");
  return h("div", {}, h("h1", {}, "Scans and response actions"),
    h("p", { class: "muted" }, "Remote scans and response actions (isolation, quarantine, delete, process kill, registry, timeline, threat intel, schedules). Every request is in the audit log."),
    jobsTable(list, true));
}

async function enroll() {
  const d = await api("GET", "/api/enroll");
  const host = location.hostname;
  const label = h("input", { placeholder: "e.g. Office laptops", maxlength: "80" });
  const uses = h("input", { type: "number", min: "1", max: "500", value: "1" });
  const hours = h("select", {}, [["24", "24 hours"], ["72", "3 days"], ["168", "7 days"], ["1", "1 hour"]].map(([v, t]) => h("option", { value: v }, t)));
  const out = h("div", {});
  const create = async () => {
    const r = await api("POST", "/api/enroll", { label: label.value, uses: Number(uses.value), hours: Number(hours.value) });
    // Browsing on the console PC as localhost: agents on other computers need the PC's name or LAN address.
    const local = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(host);
    const url = "https://" + (local ? r.hostname : host) + ":" + r.port;
    const alts = local ? [r.hostname].concat(r.addresses || []).map((a) => "https://" + a + ":" + r.port) : [];
    out.replaceChildren(h("div", { class: "card" },
      h("h2", {}, "Enrollment code"),
      h("div", { class: "big" }, r.code),
      h("p", { class: "error" }, "Copy it now. It is shown only once and works " + r.uses + " time(s) for " + r.hours + " hour(s)."),
      h("p", {}, "On each laptop or desktop, run EFD_Setup.exe, tick ", h("b", {}, "EFD Agent"), ", and enter these values:"),
      h("div", { class: "kv" },
        h("div", {}, "Server URL"), h("div", {}, h("code", {}, url),
          alts.length > 1 ? h("div", { class: "muted small" }, "If the name does not resolve, use an IP: " + alts.slice(1).join("  or  ")) : null,
          local ? h("div", { class: "muted small" }, "On this console PC itself, https://localhost:" + r.port + " also works.") : null),
        h("div", {}, "Code"), h("div", {}, h("code", {}, r.code)),
        h("div", {}, "Fingerprint"), h("div", {}, h("code", {}, r.fingerprint))),
      h("p", {}, "Or install silently from an admin prompt:"),
      h("div", { class: "codebox" }, 'EFD_Setup.exe /S /AGENT /SERVER="' + url + '" /CODE="' + r.code + '" /FP="' + r.fingerprint + '"'),
      h("p", {}, "Or, if EFD is already installed:"),
      h("div", { class: "codebox" }, '"C:\\Program Files\\EFD\\agent\\EFD_Agent.exe" enroll --server ' + url + " --code " + r.code + " --fingerprint " + r.fingerprint),
      h("p", { class: "muted small" }, "The agent checks the server certificate against this fingerprint, so it cannot be redirected to another server.")));
    state.sub = true; // keep the one-time code on screen: no auto refresh until the admin leaves this page
    loadTokens();
  };
  const tokensHolder = h("div", {});
  const loadTokens = async () => {
    const t = await api("GET", "/api/enroll");
    tokensHolder.replaceChildren(table([["Label", (t) => t.label], ["Uses left", (t) => t.uses_left], ["Created by", (t) => t.created_by],
      ["Expires", (t) => new Date(t.expires).toLocaleString()],
      ["", (t) => h("button", { class: "danger", onclick: async () => { await api("DELETE", "/api/enroll/" + t.id); loadTokens(); } }, "Revoke")]],
      t.tokens));
  };
  await loadTokens();
  return h("div", {},
    h("h1", {}, "Add endpoints"),
    h("div", { class: "card" },
      h("p", {}, "Create an enrollment code, then use it on each laptop or desktop you want to monitor."),
      h("div", { class: "row" },
        h("label", { class: "grow" }, "Label", label), h("label", {}, "How many endpoints", uses), h("label", {}, "Valid for", hours)),
      h("button", { class: "primary", onclick: () => create().catch((e) => out.replaceChildren(h("div", { class: "error" }, e.message))) }, "Create code")),
    out,
    h("h2", {}, "Active codes"),
    tokensHolder,
    h("p", { class: "muted small" }, "Server certificate SHA-256: ", h("code", {}, d.fingerprint)));
}

// ------------------------------------------------------------ endpoint installer

async function installer() {
  const d = await api("GET", "/api/installer");
  const host = location.hostname;
  const local = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(host);
  const url = "https://" + (local ? d.hostname : host) + ":" + d.port;
  const mb = (n) => (n / 1048576).toFixed(1) + " MB";
  if (!d.available) {
    return h("div", {},
      h("h1", {}, "Endpoint installer"),
      h("div", { class: "card" },
        h("p", { class: "error" }, "This console package does not include EFD_Setup.exe."),
        h("p", {}, "Copy EFD_Setup.exe into the folder ", h("code", {}, "installer"), " next to the console program (for example C:\\Program Files\\EFD Server\\installer), then reload this page.")));
  }
  return h("div", {},
    h("h1", {}, "Endpoint installer"),
    h("div", { class: "card installer-card" },
      h("div", { class: "installer-head" },
        h("img", { src: "efd-icon.png", alt: "" }),
        h("div", {},
          h("h2", {}, "EFD full package for Windows laptops and desktops"),
          h("p", { class: "muted" }, "EFD Dashboard with its system tray icon, collection scripts, YARA engine and rules, Linux edition and the optional EFD Agent that reports to this console."))),
      h("div", { class: "kv" },
        h("div", {}, "File"), h("div", {}, h("code", {}, d.name)),
        h("div", {}, "Version"), h("div", {}, d.version || "bundled with this console"),
        h("div", {}, "Size"), h("div", {}, mb(d.size)),
        h("div", {}, "SHA-256"), h("div", {}, h("code", {}, d.sha256))),
      h("div", { class: "row" },
        h("a", { class: "button primary", href: "/api/installer/download", download: "EFD_Setup.exe" }, "Download EFD_Setup.exe"),
        h("button", { class: "ghost", onclick: () => go("enroll") }, "Create an enrollment code")),
      h("p", { class: "muted small" }, "Check the download on the endpoint before running it: ", h("code", {}, "Get-FileHash .\\EFD_Setup.exe -Algorithm SHA256"), " must show the SHA-256 above. Every download is written to the audit log.")),
    h("div", { class: "card" },
      h("h2", {}, "Install on a laptop or desktop"),
      h("ol", {},
        h("li", {}, "Download EFD_Setup.exe and copy it to the endpoint (or share it from a file server)."),
        h("li", {}, "Run it as administrator. Keep ", h("b", {}, "EFD Dashboard and scripts"), " ticked and tick ", h("b", {}, "EFD Agent"), "."),
        h("li", {}, "On the EFD Agent page enter this console's URL, an enrollment code from ", h("a", { href: "#", onclick: (e) => { e.preventDefault(); go("enroll"); } }, "Add endpoints"), " and the fingerprint below."),
        h("li", {}, "After setup the EFD icon stays in the system tray, also after the Dashboard is closed, and the endpoint appears under Endpoints.")),
      h("div", { class: "kv" },
        h("div", {}, "Server URL"), h("div", {}, h("code", {}, url),
          local && d.addresses && d.addresses.length ? h("div", { class: "muted small" }, "Or by IP: " + d.addresses.map((a) => "https://" + a + ":" + d.port).join("  or  ")) : null),
        h("div", {}, "Fingerprint"), h("div", {}, h("code", {}, d.fingerprint))),
      h("p", {}, "Silent install with the agent (admin prompt, replace <code> with an enrollment code):"),
      h("div", { class: "codebox" }, 'EFD_Setup.exe /S /AGENT /SERVER="' + url + '" /CODE="<code>" /FP="' + d.fingerprint + '"')),
    await personalPackageCard(url));
}

// Personal install package (round 16): one package per user, Windows or Linux, with its own one-use enrollment code.
// The Admin confirms with their own password; the endpoint enrolls by itself, named after the user, and reports
// whether it is a laptop or a desktop.
async function personalPackageCard(url) {
  if (isViewer()) return null;
  let caps = { windows: false, linux: false };
  try { caps = await api("GET", "/api/installer/package"); } catch { /* shown as unavailable */ }
  const user = h("input", { type: "text", placeholder: "e.g. Maria Santos or msantos", maxlength: 64 });
  const os = h("select", {},
    h("option", { value: "windows", disabled: !caps.windows }, "Windows 10/11 (zip: EFD_Setup.exe + one-click installer)"),
    h("option", { value: "linux", disabled: !caps.linux }, "Linux (tar.gz: agent + EFD for Linux + install.sh)"));
  if (!caps.windows && caps.linux) os.value = "linux";
  const srv = h("input", { type: "text", value: url, maxlength: 200 });
  const hours = h("select", {}, ...[[24, "1 day"], [72, "3 days"], [168, "7 days"], [720, "30 days"]].map(([v, t]) => h("option", { value: v, selected: v === 72 }, t)));
  const pw = h("input", { type: "password", autocomplete: "current-password" });
  const msg = h("p", { class: "error" });
  const out = h("div", {});
  const build = h("button", { class: "primary" }, "Build package");
  build.onclick = async () => {
    msg.textContent = ""; out.replaceChildren();
    build.disabled = true; build.textContent = "Building...";
    try {
      const r = await api("POST", "/api/installer/package", { user: user.value, os: os.value, serverUrl: srv.value, hours: Number(hours.value), myPassword: pw.value });
      pw.value = "";
      out.replaceChildren(h("div", { class: "card inner" },
        h("p", {}, h("b", {}, r.name), " for ", h("b", {}, r.user), " (" + (r.size / 1048576).toFixed(1) + " MB)"),
        h("div", { class: "kv" },
          h("div", {}, "SHA-256"), h("div", {}, h("code", {}, r.sha256)),
          h("div", {}, "Enrollment code"), h("div", {}, "inside the package, works once, expires " + new Date(r.expires).toLocaleString())),
        h("div", { class: "row" }, h("a", { class: "button primary", href: r.download, download: r.name }, "Download " + r.name)),
        h("p", { class: "muted small" }, r.os === "windows"
          ? "The user unzips it and double-clicks \"Install EFD.cmd\". The download link works for one hour."
          : "The user runs: tar -xzf " + r.name + " && cd " + r.name.replace(/\.tar\.gz$/, "") + " && sudo ./install.sh. The download link works for one hour.")));
      toast("Package built for " + r.user);
    } catch (e) { msg.textContent = e.message; }
    build.disabled = false; build.textContent = "Build package";
  };
  return h("div", { class: "card" },
    h("h2", {}, "Personal install package (Windows or Linux)"),
    h("p", { class: "muted" }, "Build an install package for one user. It contains everything for their laptop or desktop plus a new one-use enrollment code, so the computer joins this console by itself, named after the user. The agent detects whether it is a laptop or a desktop. Your admin password is required and every package is written to the audit log."),
    h("label", {}, "User", user), h("label", {}, "Operating system", os), h("label", {}, "Server URL the endpoint uses", srv),
    h("label", {}, "Code valid for", hours), h("label", {}, "Your password, to confirm", pw), msg,
    h("div", { class: "row" }, build),
    (!caps.windows || !caps.linux) ? h("p", { class: "muted small" }, (!caps.windows ? "Windows packages need EFD_Setup.exe in the installer folder. " : "") + (!caps.linux ? "Linux packages need the Linux agent in installer/linux (included in the release packages)." : "")) : null,
    out);
}

// ------------------------------------------------------------ updates

// Admin Console updates without reinstalling: install a newer (or revised) EFD_Server_Setup.exe from the update feed
// or an upload. The console runs it silently, restarts, keeps its data, and open pages reload by themselves.
async function consoleUpdateCard() {
  let cu;
  try { cu = await api("GET", "/api/console-update"); } catch { return null; }
  const out = h("div", { class: "error" });
  const av = cu.available;
  const auto = h("input", { type: "checkbox", disabled: !cu.canSelfUpdate }); auto.checked = cu.autoInstall;
  const file = h("input", { type: "file", accept: ".exe,.zip" });
  const started = () => {
    toast("Installing the Admin Console update. It restarts in about a minute; this page reloads by itself.");
    document.body.append(h("div", { class: "upd-banner" }, "Installing the Admin Console update... this page reloads by itself when it is back."));
  };
  const confirmInstall = (what, run) => dialog("Install Admin Console update", [
    h("p", {}, "Install " + what + " now?"),
    h("p", { class: "muted small" }, "The console stops for about a minute while the installer replaces the program. Your database, certificate, users, endpoints and settings are kept. Agents keep working and send their data when it is back.")],
    "Yes, install", run);
  const linux = cu.platform === "linux" && !cu.canSelfUpdate;
  return h("div", { class: "card" }, h("h2", {}, "Admin Console updates (no reinstall needed)"),
    h("p", { class: "muted small" }, "Open console pages reload by themselves within 10 seconds when the console is updated, so you never need to refresh or reinstall by hand."),
    h("div", { class: "kv" },
      h("div", {}, "Running"), h("div", {}, h("b", {}, cu.version), " built " + when(cu.buildTime), h("span", { class: "muted small" }, "  (build " + cu.build + ")")),
      h("div", {}, "Last check"), h("div", {}, cu.lastCheck ? when(cu.lastCheck) + ": " + (cu.lastCheckResult || "") : "never"),
      av && av.newer ? h("div", {}, "Available") : null,
      av && av.newer ? h("div", {}, h("b", { class: "ok" }, av.reason), av.sha256 ? h("div", { class: "muted small" }, "SHA-256 " + av.sha256) : h("div", { class: "c-high small" }, "No SHA-256 published with this release, so it cannot be installed from the feed. Add SHA256SUMS.txt to the release, or upload the file below.")) : null,
      cu.lastInstall ? h("div", {}, "Last update") : null, cu.lastInstall ? h("div", {}, when(cu.lastInstall) + ": " + (cu.lastInstallResult || "")) : null),
    linux ? h("div", { class: "note" }, "This console runs on Linux as the user efd, so it cannot replace itself. Download the new EFD_Server_linux.tar.gz and run:", h("div", { class: "codebox" }, cu.linuxCommand), "Your data in /var/lib/efd-server is kept.") : null,
    linux ? null : h("label", { class: "inline" }, auto, " Install Admin Console updates automatically (checks the update feed every 6 hours; only installs a release with a published SHA-256)"),
    out,
    h("div", { class: "row" },
      h("button", { class: "glow", onclick: async (e) => {
        out.textContent = ""; e.target.disabled = true;
        try { await api("POST", "/api/console-update/settings", { autoInstall: auto.checked }); await api("POST", "/api/console-update/check"); render(false); }
        catch (err) { out.textContent = err.message; e.target.disabled = false; }
      } }, "Save and check now"),
      linux ? null : h("button", { class: "primary", disabled: !(av && av.installable), title: av && av.installable ? "" : "Check first; enabled when the feed has a newer installer with a SHA-256", onclick: () => confirmInstall("the update from " + (av.release || "the update feed"), async () => {
        await api("POST", "/api/console-update/install-feed"); started();
      }) }, "Install update from GitHub")),
    linux ? null : h("h3", { style: "margin-top:18px" }, "Or upload the installer"),
    linux ? null : h("p", { class: "muted small" }, "EFD_Server_Setup.exe or EFD_Server_Setup.zip from the release. It is checked to be the EFD Admin Console installer before it runs."),
    linux ? null : h("div", { class: "row" }, file,
      h("button", { class: "primary", disabled: !cu.canSelfUpdate, onclick: () => {
        out.textContent = "";
        const f = file.files[0];
        if (!f) { out.textContent = "Choose EFD_Server_Setup.exe or .zip first."; return; }
        confirmInstall(f.name, async () => { await apiRaw("POST", "/api/console-update/upload", await f.arrayBuffer(), "application/octet-stream"); started(); });
      } }, "Upload and install")));
}

// Link to a GitHub release page (https://github.com/Crisvil/Endpoint-Forensics-Detection/releases/tag/<version>).
const RELEASES = "https://github.com/Crisvil/Endpoint-Forensics-Detection/releases";
const tagUrl = (v) => v && v !== "?" && v !== "none" ? RELEASES + "/tag/" + encodeURIComponent(String(v).replace(/^v/i, "")) : RELEASES;
const relLink = (url, text) => h("a", { href: url || RELEASES, target: "_blank", rel: "noopener noreferrer", class: "rel-link" }, text);

async function updates() {
  const [u, cuCard, tiCard] = await Promise.all([api("GET", "/api/updates"), consoleUpdateCard(), threatIntelCard()]);
  const pkg = (k) => u.packages.find((p) => p.kind === k);
  const checkOut = h("div", {});
  const feed = h("input", { value: u.feed, maxlength: "400" });
  const auto = h("input", { type: "checkbox" }); auto.checked = u.autoUpdate;
  const msg = h("div", { class: "error" });

  const showCheck = (r) => checkOut.replaceChildren(h("div", { class: "card" },
    h("div", { class: "kv" },
      h("div", {}, "Console"), h("div", {}, r.consoleUpdate ? h("b", { class: "ok" }, "Version " + r.consoleLatest + " is available") : "Up to date" + (r.consoleLatest ? " (latest " + r.consoleLatest + ")" : "")),
      r.release ? h("div", {}, "Latest release") : null, r.release ? h("div", {}, r.release) : null,
      r.agentLatest ? h("div", {}, "Windows agent (EFD_Setup.exe)") : null, r.agentLatest ? h("div", {}, h("b", { class: r.agentNewer ? "ok" : null }, r.agentLatest + (r.agentNewer ? " is available" : "")), "  ",
        relLink(r.releaseTagUrl || tagUrl(r.agentLatest), "Release " + r.agentLatest), r.agentWinUrl ? ["  ", relLink(r.agentWinUrl, "Download")] : null) : null,
      r.agentLatest ? h("div", {}, "Linux agent (EFD_Server_linux.tar.gz)") : null, r.agentLatest ? h("div", {}, h("b", {}, r.agentLatest), "  ",
        relLink(r.releaseTagUrl || tagUrl(r.agentLatest), "Release " + r.agentLatest), r.agentLinuxUrl ? ["  ", relLink(r.agentLinuxUrl, "Download")] : null) : null,
      h("div", {}, "Signature pack"), h("div", {}, r.signaturesUrl ? (r.signaturesLatest || "available") : "none in the feed")),
    h("div", { class: "row" },
      h("a", { href: r.releaseTagUrl || r.consoleUrl || RELEASES, target: "_blank", rel: "noopener noreferrer" }, "Open the download page"),
      r.signaturesUrl ? h("button", { class: "primary", onclick: () => fetchSigs() }, "Download and publish the signature pack") : null),
    r.releaseNotes ? h("div", { class: "codebox" }, r.releaseNotes) : null));

  const fetchSigs = async () => {
    try { await api("POST", "/api/updates/signatures/fetch"); toast("Signature pack published to agents"); render(false); }
    catch (e) { toast(e.message, true); }
  };

  const uploader = (kind, accept, needsVersion, hint) => {
    const file = h("input", { type: "file", accept });
    const ver = needsVersion ? h("input", { placeholder: "Version, e.g. 3.6.0", maxlength: "20" }) : null;
    const notes = h("input", { placeholder: "Notes (optional)", maxlength: "200" });
    const out = h("div", { class: "error" });
    const p = pkg(kind);
    return h("div", { class: "card" },
      h("h3", {}, { "signatures": "Detection signatures (YARA, IOCs, hashes)", "agent-win": "Windows agent package (EFD_Setup.exe)", "agent-linux": "Linux agent (EFD_Agent)" }[kind]),
      h("p", { class: "muted small" }, hint, kind === "signatures" ? null : [" Get it from ", relLink(tagUrl(u.efdRelease), "GitHub release " + u.efdRelease), "."]),
      p ? h("div", { class: "kv" },
        h("div", {}, "Published"), h("div", {}, h("b", {}, p.version), " by " + (p.uploaded_by || "?") + ", " + when(p.uploaded),
          kind === "signatures" ? null : ["  ", relLink(tagUrl(p.version), "Release " + p.version + " on GitHub")]),
        h("div", {}, "Size"), h("div", {}, bytes(p.size)),
        h("div", {}, "SHA-256"), h("div", {}, h("code", {}, p.sha256)),
        p.notes ? h("div", {}, "Notes") : null, p.notes ? h("div", {}, p.notes) : null) : h("p", { class: "muted" }, "Nothing published yet."),
      h("div", { class: "row" }, file, ver, notes),
      out,
      h("div", { class: "row" },
        h("button", { class: "primary", onclick: async (e) => {
          out.textContent = "";
          const f = file.files[0];
          if (!f) { out.textContent = "Choose a file first."; return; }
          e.target.disabled = true; e.target.textContent = "Uploading...";
          try {
            const qs = "?version=" + encodeURIComponent(ver ? ver.value : "") + "&notes=" + encodeURIComponent(notes.value);
            await apiRaw("POST", "/api/packages/" + kind + qs, await f.arrayBuffer(), "application/octet-stream");
            toast("Published " + f.name); render(false);
          } catch (err) { out.textContent = err.message; e.target.disabled = false; e.target.textContent = "Publish"; }
        } }, "Publish"),
        p ? h("button", { class: "danger", onclick: async () => { await api("DELETE", "/api/packages/" + kind); render(false); } }, "Withdraw") : null));
  };

  return h("div", {}, h("h1", {}, "Updates"),
    h("div", { class: "card" }, h("h2", {}, "EFD Admin Console"),
      h("div", { class: "kv" },
        h("div", {}, "Installed version"), h("div", {}, h("b", {}, u.consoleVersion), " (EFD " + u.efdRelease + ")  ", relLink(u.releaseTagUrl, "Release " + u.efdRelease + " on GitHub"),
          "  ", relLink(u.releasesUrl, "All releases")),
        h("div", {}, "Last check"), h("div", {}, u.lastCheck ? when(u.lastCheck) + ": " + (u.lastCheckResult || "") : "never")),
      h("label", {}, "Update feed (GitHub latest-release API or an efd-update.json URL)", feed),
      h("label", { class: "inline" }, auto, " Push agent updates: endpoints older than the published agent package update themselves on their next check-in"),
      msg,
      h("div", { class: "row" },
        h("button", { onclick: async () => { msg.textContent = ""; try { await api("POST", "/api/updates/settings", { feed: feed.value, autoUpdate: auto.checked }); toast("Update settings saved"); } catch (e) { msg.textContent = e.message; } } }, "Save update settings"),
        h("button", { class: "primary", onclick: async (e) => {
          msg.textContent = ""; e.target.disabled = true;
          try { showCheck(await api("POST", "/api/updates/check")); } catch (err) { msg.textContent = err.message; } finally { e.target.disabled = false; }
        } }, "Check for updates"))),
    checkOut,
    cuCard,
    tiCard,
    h("h2", {}, "Packages published to agents"),
    h("p", { class: "muted" }, "Agents download these over their pinned HTTPS connection and verify the SHA-256 before using them. Signature packs are installed automatically; agent packages only when Push agent updates is on."),
    uploader("signatures", ".zip", false, "A .zip with manifest.json, rules/*.yar and iocs/*.csv, iocs/bad_hashes.txt. Agents install it into scripts\\rules\\updates and scripts\\iocs\\updates and use it in every scan."),
    uploader("agent-win", ".exe", true, "The EFD_Setup.exe of the new release. Agents run it silently (/S /AGENT), which also updates the EFD Dashboard and scripts on that endpoint."),
    uploader("agent-linux", "", true, "The EFD_Agent program from EFD_Server_linux.tar.gz (agent folder). Linux agents replace their binary and restart."),
    h("div", { class: "row charts" },
      h("div", { class: "card grow" }, h("h3", {}, "Agent versions in the fleet"),
        table([["Version", (r) => r.version], ["Endpoints", (r) => r.n], ["Release", (r) => r.version && r.version !== "?" ? relLink(tagUrl(r.version), "releases/tag/" + r.version) : ""]], u.agentVersions)),
      h("div", { class: "card grow" }, h("h3", {}, "Signature versions in the fleet"),
        table([["Version", (r) => r.version], ["Endpoints", (r) => r.n]], u.signatureVersions))));
}

async function audit() {
  const rows = await api("GET", "/api/audit");
  return h("div", {}, h("h1", {}, "Audit log"),
    table([["Time", (a) => new Date(a.time).toLocaleString()], ["Who", (a) => a.actor], ["Action", (a) => a.action],
      ["Target", (a) => a.target, "wrap"], ["Detail", (a) => a.detail, "wrap"], ["From", (a) => a.ip]], rows));
}

async function settings() {
  const admins = await api("GET", "/api/admins");
  const cur = h("input", { type: "password", autocomplete: "current-password" });
  const pw1 = h("input", { type: "password", autocomplete: "new-password" });
  const pw2 = h("input", { type: "password", autocomplete: "new-password" });
  const msg = h("div", { class: "error" });
  const nu = h("input", { maxlength: "64", autocomplete: "off" });
  const np = h("input", { type: "password", autocomplete: "new-password" });
  const mine = h("input", { type: "password", autocomplete: "current-password" });
  const msg2 = h("div", { class: "error" });
  const theme = h("div", { class: "seg-buttons" }, THEMES.map(([v, t]) =>
    h("button", { class: themePref() === v ? "primary" : null, onclick: () => { setTheme(v); render(false); } }, t)));
  return h("div", {}, h("h1", {}, "Settings"),
    h("div", { class: "card" }, h("h2", {}, "Appearance"),
      h("p", { class: "muted small" }, "Theme for this browser. Slate purple has a dark gray sidebar, a light gray workspace and purple-gray accents. Match Windows follows the light or dark mode of this computer."),
      theme),
    h("div", { class: "card" }, h("h2", {}, "Server"),
      h("div", { class: "kv" }, h("div", {}, "Address"), h("div", {}, h("code", {}, location.origin)),
        h("div", {}, "Version"), h("div", {}, state.version, " ", h("a", { onclick: () => go("updates") }, "Updates")),
        h("div", {}, "Certificate SHA-256"), h("div", {}, h("code", {}, state.fingerprint)))),
    await protectionSection(),
    await aiSettingsCard(),
    await usersSection(admins, nu, np, mine, msg2),
    h("div", { class: "card" }, h("h2", {}, "Change my password"),
      h("label", {}, "Current password", cur), h("label", {}, "New password (12+ characters)", pw1), h("label", {}, "Confirm new password", pw2), msg,
      h("button", { class: "primary", onclick: async () => {
        msg.textContent = "";
        if (pw1.value !== pw2.value) { msg.textContent = "Passwords do not match."; return; }
        try { await api("POST", "/api/auth/password", { current: cur.value, password: pw1.value }); showAuth(false); }
        catch (e) { msg.textContent = e.message; } } }, "Change password")));
}

// ------------------------------------------------------------ endpoint protection policy (Settings)
// VPN blocking with an editable vendor list, and the text of the EFD block notice shown on the endpoint.
async function protectionSection() {
  const p = await api("GET", "/api/protection");
  const ro = isViewer();
  const on = h("input", { type: "checkbox", disabled: ro });
  on.checked = !!p.blockVpn;
  const list = h("textarea", { rows: "12", class: "mono", spellcheck: "false", disabled: ro });
  list.value = p.vendorsText || "";
  const count = h("span", { class: "muted small" });
  const countNow = () => { count.textContent = list.value.split("\n").filter((l) => l.trim() && !l.trim().startsWith("#")).length + " VPN products in the list"; };
  list.oninput = countNow; countNow();
  const msgBox = h("textarea", { rows: "3", maxlength: "600", disabled: ro });
  msgBox.value = p.blockMessage || p.defaultMessage || "";
  const err = h("div", { class: "error" });
  const aiMode = h("select", { disabled: ro },
    h("option", { value: "off" }, "Off: do not watch AI tools"),
    h("option", { value: "flag" }, "Flag: report unsanctioned AI tools and services (default)"),
    h("option", { value: "block" }, "Block: also block their websites and stop their programs"));
  aiMode.value = p.aiMode || "flag";
  const aiList = h("textarea", { rows: "4", class: "mono", spellcheck: "false", disabled: ro, placeholder: "One sanctioned tool per line, e.g. Microsoft Copilot" });
  aiList.value = p.sanctionedAiText || "";
  const status = p.saved
    ? "Saved " + when(p.updated) + (p.updatedBy ? " by " + p.updatedBy : "") + ". Applied on " + p.applied + " of " + p.endpoints + " Windows endpoints (agents pick it up within about 10 seconds)."
    : "Not saved yet: endpoints use their own Dashboard setting (VPN blocking is off by default).";
  return h("div", { class: "card" }, h("h2", {}, "Endpoint protection policy"),
    h("p", { class: "muted small" }, "Applies to every endpoint with the EFD Agent. When VPN blocking is on, the agent blocks the websites of the products below, stops their programs and services, and moves downloaded VPN installers into EFD quarantine. Users see the EFD block notice. On a managed endpoint the list cannot be changed in the EFD Dashboard."),
    h("label", { class: "inline" }, on, h("b", {}, "Block commercial and open-source VPN clients")),
    h("div", { class: "row" }, h("h3", { class: "grow" }, "VPN products"), count,
      ro ? null : h("button", { class: "ghost", onclick: () => { list.value = p.defaultsText; countNow(); } }, "Reset to EFD defaults")),
    h("p", { class: "muted small" }, "One product per line: ", h("code", {}, "Name | programs | websites"), ". Programs and websites are comma separated; * is a wildcard, for example ",
      h("code", {}, "NordVPN | nordvpn*.exe | nordvpn.com, nordcdn.com"), ". Lines starting with # are ignored."),
    list,
    h("h3", {}, "Block notice"),
    h("p", { class: "muted small" }, "Shown on the endpoint with the EFD logo, the blocked site or program, the time and an incident ID the user can quote to IT."),
    msgBox,
    ro ? null : h("button", { class: "ghost", onclick: () => { msgBox.value = p.defaultMessage; } }, "Use the suggested wording"),
    h("h3", {}, "AI / LLM tools"),
    h("p", { class: "muted small" }, "EFD recognises " + (p.aiTools || []).length + " AI tools and services (" + (p.aiTools || []).slice(0, 8).map((t) => t.name).join(", ") + " and more). Tools on the sanctioned list are never reported. Use the tool name as EFD shows it."),
    h("label", {}, "Unsanctioned AI tools", aiMode),
    h("label", {}, "Sanctioned AI tools (company approved)", aiList),
    h("p", { class: "muted small" }, status), err,
    ro ? null : h("button", { class: "primary", onclick: async () => {
      err.textContent = "";
      try {
        await api("POST", "/api/protection", { blockVpn: on.checked, vendorsText: list.value, blockMessage: msgBox.value, aiMode: aiMode.value, sanctionedAiText: aiList.value });
        toast("Protection policy saved. Endpoints apply it within about 10 seconds.");
        render(false);
      } catch (e) { err.textContent = e.message; }
    } }, "Save and apply to all endpoints"));
}

// ------------------------------------------------------------ installation guide
// Step-by-step setup of the console and the endpoints, with screenshots (codes and fingerprints in them are blurred).
const GUIDE = [
  ["Install the EFD Admin Console", [
    ["01-console-setup-welcome", "1. On the server PC, run EFD_Server_Setup.exe as administrator and click Next on the welcome page."],
    ["02-console-setup-folder", "2. Keep the default folder (C:\\Program Files\\EFD Server) or pick another one, then click Install."],
    ["03-console-setup-installing", "3. Setup copies the console, creates its own HTTPS certificate, opens TCP port 8443 in Windows Firewall and installs the EFDServer service."],
    ["04-console-setup-finish", "4. Click Finish. The console starts automatically with Windows. Open https://localhost:8443 on the server; the browser warns about the self-signed certificate once, compare its SHA-256 with the one on the sign-in page and continue."]]],
  ["First sign-in", [
    [null, "5. The first time, the sign-in page asks you to create the first administrator. Use a password of 12 characters or more. More users (Admin or read-only Viewer) and invitation codes are added later in Settings."],
    ["05-overview", "6. The Overview shows all endpoints, their latest verdict, the severity donuts, MITRE ATT&CK techniques and live alerts. Click a number or a donut slice to drill down."]]],
  ["Connect the endpoints", [
    ["06-add-endpoints", "7. Open Add endpoints and create an enrollment code (choose how many endpoints may use it and for how long). The code, the server URL and the certificate fingerprint are shown only once."],
    ["07-endpoint-installer", "8. Open Endpoint installer and download EFD_Setup.exe (or copy it from the release folder). Check its SHA-256 on the endpoint before you run it."],
    [null, "9. On each laptop or desktop, run EFD_Setup.exe as administrator, tick EFD Agent and enter the server URL, enrollment code and fingerprint. For silent installs use the command shown on the Add endpoints page. The endpoint appears on the Endpoints page within about 10 seconds."]]],
  ["Investigate and respond", [
    ["08-endpoint-page", "10. Endpoints lists every enrolled device with its status. Open one to see its inventory, findings, web & app protection events, threat graph and the Respond actions (isolate, quarantine, kill process, registry search)."],
    ["09-run-scan", "11. Run scan starts a quick triage, full collection, malware scan or darkweb check on the endpoint through the agent. Results come back automatically."],
    ["10-findings", "12. Findings shows the findings from the latest report of each endpoint. Filter by severity, search, tick rows to export PDF or Excel or to delete them. Click a row for details and the recommended action."],
    ["11-reports-remediation", "13. Remediation shows what was contained on each endpoint (from the console or the EFD Dashboard) and builds the remediation report."],
    ["12-scans", "14. Scans lists every scan request with its state and result."]]],
  ["Keep it under control", [
    ["13-audit-log", "15. Audit log records every sign-in, scan, response action, download and policy change with the user and time."],
    ["14-settings-users", "16. Settings: theme, server certificate, users and roles, invitation codes, your password and the endpoint protection policy (VPN blocking and the block notice)."]]],
];
async function guide() {
  const toc = h("ol", { class: "guide-toc" }, GUIDE.map(([title], i) => h("li", {}, h("a", { onclick: () => { const el = document.getElementById("guide-" + i); if (el) el.scrollIntoView({ behavior: "smooth" }); } }, title))));
  return h("div", { class: "guide" }, h("h1", {}, "Installation guide"),
    h("p", { class: "muted" }, "How to install the EFD Admin Console, connect endpoints with the EFD Agent and use the console day to day. Screenshots are from a real installation; enrollment codes and fingerprints in them are blurred."),
    h("div", { class: "card" }, h("h3", {}, "Contents"), toc),
    GUIDE.map(([title, steps], i) => h("section", { class: "card guide-sec", id: "guide-" + i }, h("h2", {}, title),
      steps.map(([img, text]) => h("div", { class: "guide-step" }, h("p", {}, text),
        img ? h("a", { href: "/guide/" + img + ".png", target: "_blank", rel: "noopener" }, h("img", { src: "/guide/" + img + ".png", alt: text, loading: "lazy" })) : null)))),
    h("div", { class: "card" }, h("h2", {}, "Requirements and tips"),
      h("ul", {},
        h("li", {}, "Server: Windows 10/11 or Windows Server 2016+ (x64), or Linux with the EFD_Server_linux package. Endpoints: Windows 10/11 x64."),
        h("li", {}, "Endpoints must reach the server on TCP 8443. The agent pins the server certificate fingerprint, so it cannot be redirected to another server."),
        h("li", {}, "Update endpoints by installing the newer EFD_Setup.exe over the old one; enrollment is kept. An old build may still show older failed scans in Scans."),
        h("li", {}, "Ransomware, YARA, VPN and web protection detections arrive on this console within about a second while you are signed in."))));
}

// ------------------------------------------------------------ roles, sticky summary

const isViewer = () => state.role === "Viewer";

// Every console page keeps its title row (and its search/filter bar when it has one, class "page-head") at the top
// while the content scrolls, and table column headers stay visible under it. The heights are measured into CSS
// variables so the sticky title, summary panel and table headers stack without covering each other.
function pinPageHead(node) {
  if (!node || !node.firstElementChild) return;
  let head = node.querySelector(":scope > .page-head");
  const first = node.firstElementChild;
  if (!head && !first.classList.contains("sticky-summary") && (first.tagName === "H1" || (first.classList.contains("row") && first.querySelector(":scope > h1")))) {
    head = first; head.classList.add("page-head");
  }
  const main = $("main");
  const measure = () => {
    if (!document.contains(node)) return;
    const hh = head && document.contains(head) ? Math.ceil(head.getBoundingClientRect().height) : 0;
    const sum = node.querySelector(".sticky-summary");
    main.style.setProperty("--head-h", hh + "px");
    main.style.setProperty("--sum-h", (sum ? Math.ceil(sum.getBoundingClientRect().height) : 0) + "px");
  };
  if (state.headObs) state.headObs.disconnect();
  if (window.ResizeObserver) {
    state.headObs = new ResizeObserver(measure);
    if (head) state.headObs.observe(head);
    const sum = node.querySelector(".sticky-summary"); if (sum) state.headObs.observe(sum);
  }
  if (head) {
    const onScroll = () => {
      if (!document.contains(head)) { main.removeEventListener("scroll", onScroll); return; }
      if (main.scrollTop > 90) head.classList.add("compact"); else if (main.scrollTop < 10) head.classList.remove("compact");
    };
    main.addEventListener("scroll", onScroll);
  }
  requestAnimationFrame(measure);
}

// Summary panels (tiles and donuts) stay at the top while the lists below scroll; they shrink once scrolled.
function stickySummary(...nodes) {
  const box = h("div", { class: "sticky-summary" }, ...nodes);
  const main = $("main");
  // Hysteresis: shrinking the panel changes the scroll height, so the on/off points are apart to avoid flicker.
  const onScroll = () => {
    if (!document.contains(box)) { main.removeEventListener("scroll", onScroll); return; }
    if (main.scrollTop > 90) box.classList.add("compact"); else if (main.scrollTop < 10) box.classList.remove("compact");
  };
  main.addEventListener("scroll", onScroll);
  return box;
}

// ------------------------------------------------------------ response actions (Admin only)

function policyOf(a) { try { return a.policy_state ? JSON.parse(a.policy_state) : {}; } catch { return {}; } }
function scheduleText(p) {
  const m = p && p.schedules && p.schedules.Malware;
  if (!m || !m.frequency || m.frequency === "Off") return "Off";
  return ({ Hourly: "Hourly", Daily: "Daily", Weekly: "Weekly (" + (m.day || "") + ")", TwiceMonthly: "1st and 15th" }[m.frequency] || m.frequency) + " at " + (m.time || "") + " (" + (m.scanType || "Quick") + ")";
}

const ACTION_INFO = {
  "isolate": ["Isolate endpoint", "Blocks all network traffic except this console (and loopback/DHCP) with Windows Firewall. The previous firewall state is saved; Release restores it. Survives a reboot."],
  "release": ["Release isolation", "Restores the firewall state saved before isolation."],
  "isolation-status": ["Isolation status", "Reads whether the endpoint is isolated."],
  "quarantine-file": ["Quarantine file", "Moves the file into C:\\EFD_Quarantine (SHA-256 and metadata kept, folder locked to SYSTEM and Administrators). It can be restored."],
  "delete-file": ["Delete file", "Deletes the file permanently. Its SHA-256 and metadata are kept in C:\\EFD_Quarantine\\deleted. This cannot be undone: prefer Quarantine."],
  "restore-file": ["Restore file", "Puts a quarantined file back where it was."],
  "kill-process": ["Kill process", "Stops the process. Core Windows processes and EFD are refused."],
  "reg-search": ["Registry search", "Searches key names, value names and data (read-only). Default: autostart, services, software and user keys."],
  "reg-delete": ["Delete registry entry", "Exports a .reg backup to C:\\EFD_Quarantine\\registry first, then deletes the value (or key)."],
  "timeline": ["Forensic timeline", "Prefetch, process creation (4688), logons (4624), service installs (7045), Defender detections, USB devices, scheduled tasks and the findings of the latest EFD run."],
  "feeds-update": ["Update threat intel", "Downloads URLhaus, ThreatFox, MalwareBazaar, Feodo and Tor exit lists into the endpoint's IOC store (cached for offline use)."],
  "list-quarantine": ["Quarantined files", "Lists the files in the endpoint's EFD quarantine."],
  "policy": ["Schedules and USB auto-scan", "Scheduled scans and USB auto-scan on the endpoint."],
  "dashboard-lock": ["Dashboard password", "Sets or removes the password that protects the EFD Dashboard on the endpoint. Only a salted hash is sent; the person who uses the PC cannot change or remove it."],
  "webguard": ["Web & app protection", "Turns the agent's automatic website, connection and program checks on or off. Checks are reputation lookups against the local threat intel; no traffic is read or changed."],
};

// fields: [[key, label, placeholder, value]]
function respondAction(a, kind, fields, extra) {
  const [title, info] = ACTION_INFO[kind] || [kind, ""];
  const inputs = {};
  const body = [h("p", { class: "muted small" }, info)];
  for (const [k, label, ph, val] of fields || []) {
    inputs[k] = h("input", { placeholder: ph || "", value: val || "", autocomplete: "off", maxlength: "600" });
    body.push(h("label", {}, label, inputs[k]));
  }
  const confirms = ["isolate", "release", "quarantine-file", "delete-file", "restore-file", "kill-process", "reg-delete"].includes(kind);
  const reason = h("input", { maxlength: "200", placeholder: "e.g. ransomware note found, IOC match" });
  const confirm = h("input", { placeholder: a.hostname, autocomplete: "off" });
  if (confirms) body.push(h("label", {}, "Reason (kept in the audit log)", reason), h("label", {}, "Type the hostname to confirm", confirm));
  dialog(title + " on " + a.hostname, body, title, async () => {
    const payload = Object.assign({}, extra || {}, { confirm: confirm.value, reason: reason.value });
    for (const k of Object.keys(inputs)) payload[k] = inputs[k].value;
    const r = await api("POST", "/api/agents/" + encodeURIComponent(a.id) + "/actions/" + kind, payload);
    toast(title + " queued for " + a.hostname + " (job " + r.jobId + "). The agent runs it at its next check-in (within a minute).");
    watchJob(r.jobId);
  }, ["isolate", "delete-file", "kill-process", "reg-delete", "quarantine-file"].includes(kind));
}

// Poll a job until it finishes, then show its result.
function watchJob(id, tries, onDone) {
  tries = tries || 0;
  setTimeout(async () => {
    try {
      const j = await api("GET", "/api/jobs/" + id);
      if (["done", "failed", "cancelled"].includes(j.status)) {
        toast((j.status === "done" ? "Done: " : "Failed: ") + (j.message || j.kind), j.status !== "done");
        if (onDone) onDone();
        else if (state.view === "endpoint" && !state.sub) render(true);
        else if (j.kind === "remove-artifact") render(true);
        if (j.result && ["reg-search", "timeline", "list-quarantine"].includes(j.kind)) showJobResult(id);
      } else if (tries < 400) watchJob(id, tries + 1, onDone);
    } catch { }
  }, tries < 60 ? 500 : 5000);
}

function respondPanel(a) {
  if (isViewer()) return h("div", { class: "card muted small" }, "Response actions need an Admin account (you are signed in as a Viewer).");
  const btn = (label, fn, cls) => h("button", { class: cls || null, onclick: fn }, label);
  return h("div", { class: "card respond" },
    h("h2", {}, "Respond"),
    h("p", { class: "muted small" }, "Runs on the endpoint through the EFD Agent over its authenticated connection. Admin only; every request and result is audited."),
    h("div", { class: "row" },
      a.isolated ? btn("Release isolation", () => respondAction(a, "release"), "primary") : btn("Isolate endpoint", () => respondAction(a, "isolate"), "danger"),
      btn("Quarantine file", () => respondAction(a, "quarantine-file", [["path", "Full path of the file", "C:\\Users\\Public\\file.exe"]])),
      btn("Delete file", () => respondAction(a, "delete-file", [["path", "Full path of the file", "C:\\Users\\Public\\file.exe"]]), "danger"),
      btn("Quarantined files", () => respondAction(a, "list-quarantine")),
      btn("Kill process", () => respondAction(a, "kill-process", [["pid", "Process ID", "1234"]]), "danger"),
      btn("Registry search", () => respondAction(a, "reg-search", [["query", "Search for", "e.g. onion, tor.exe, a file name"], ["key", "Under key (optional)", "e.g. HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"]])),
      btn("Delete registry entry", () => respondAction(a, "reg-delete", [["key", "Key", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"], ["valueName", "Value name (empty = whole key)", ""]]), "danger"),
      btn("Forensic timeline", () => respondAction(a, "timeline", [["days", "Days back", "30", "30"]])),
      btn("Update threat intel", () => respondAction(a, "feeds-update")),
      btn("Schedules and USB auto-scan", () => policyDialog(a)),
      btn("Dashboard password", () => dashboardLockDialog(a)),
      btn("Web & app protection: " + ((webGuardOf(a) || {}).enabled === false ? "OFF" : "ON"), () => webGuardDialog(a), (webGuardOf(a) || {}).enabled === false ? "wg-off" : "wg-on")));
}

// Dashboard password (admin lock) for the EFD Dashboard on an endpoint.
function dashboardLockDialog(a) {
  const mode = h("select", {}, h("option", { value: "set" }, "Set or change the password"), h("option", { value: "remove" }, "Remove the password"));
  const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: "8 or more characters" });
  const pw2 = h("input", { type: "password", autocomplete: "new-password" });
  const idle = h("input", { type: "number", min: "0", max: "1440", value: "15" });
  const reason = h("input", { maxlength: "200", placeholder: "e.g. only IT may open the Dashboard" });
  const confirm = h("input", { placeholder: a.hostname, autocomplete: "off" });
  const setBox = h("div", {}, h("label", {}, "Password", pw), h("label", {}, "Confirm password", pw2), h("label", {}, "Lock again after this many idle minutes (0 = never)", idle));
  mode.onchange = () => setBox.classList.toggle("hidden", mode.value === "remove");
  dialog("Dashboard password on " + a.hostname, [
    h("p", { class: "muted small" }, ACTION_INFO["dashboard-lock"][1] + " The EFD Dashboard then asks for this password when it opens and after the idle time. The agent restores the lock if someone deletes it."),
    h("label", {}, "Action", mode), setBox,
    h("label", {}, "Reason (kept in the audit log)", reason), h("label", {}, "Type the hostname to confirm", confirm)],
    "Send to endpoint", async () => {
      const body = { confirm: confirm.value, reason: reason.value };
      if (mode.value === "remove") body.remove = true;
      else {
        if (pw.value !== pw2.value) throw new Error("Passwords do not match.");
        body.password = pw.value; body.idleMinutes = idle.value;
      }
      const r = await api("POST", "/api/agents/" + encodeURIComponent(a.id) + "/actions/dashboard-lock", body);
      pw.value = ""; pw2.value = "";
      toast("Dashboard password " + (body.remove ? "removal" : "change") + " queued for " + a.hostname + " (job " + r.jobId + ")"); watchJob(r.jobId);
    });
}

// Web & app protection settings for one endpoint, with a clear ON / OFF choice that asks before it changes.
function webGuardDialog(a) {
  const w = webGuardOf(a) || {};
  const isOn = w.enabled !== false;
  const radio = (v, label, sub) => h("label", { class: "inline wg-choice" }, h("input", { type: "radio", name: "wgOn", value: v, checked: (v === "on") === isOn ? true : null }), h("span", {}, h("b", {}, label), h("br"), h("span", { class: "muted small" }, sub)));
  const onOff = h("div", { class: "choice" },
    radio("on", "ON - protect this endpoint", "Checks websites, connections, programs and downloads, and blocks what you choose below."),
    radio("off", "OFF - no checks, no blocking", "Removes EFD's website and firewall blocks from the endpoint. Nothing is reported."));
  const cb = (key, label, def) => { const i = h("input", { type: "checkbox" }); i.checked = w[key] != null ? !!w[key] : def; return [i, h("label", { class: "inline" }, i, " " + label)]; };
  const [mal, malL] = cb("blockMalicious", "Block malicious websites and command-and-control addresses (threat intel, tor2web gateways)", true);
  const [adult, adultL] = cb("blockAdult", "Block adult (pornographic) websites", true);
  const [kill, killL] = cb("killMalware", "Stop known malware when it starts and quarantine it", true);
  const [anon, anonL] = cb("blockAnonymizers", "Stop Tor and I2P programs (anonymizers)", false);
  const dl = h("select", {}, [["off", "Do not block downloads (report only)"], ["malicious", "Block known-malicious downloads (recommended)"], ["risky", "Block known-malicious and risky downloads (unsigned programs and scripts)"]]
    .map(([v, l]) => h("option", { value: v, selected: (w.downloads || "malicious") === v ? true : null }, l)));
  const opts = h("div", { class: "wg-opts" }, h("h4", {}, "Blocking"), malL, adultL, killL, anonL, h("label", {}, "Downloads", dl));
  const sync = () => { const on = onOff.querySelector("input:checked").value === "on"; opts.classList.toggle("disabled", !on); opts.querySelectorAll("input,select").forEach((x) => x.disabled = !on); $("dlgOk").textContent = on ? "Turn ON and apply" : "Turn OFF"; $("dlgOk").className = on ? "primary" : "danger"; };
  onOff.addEventListener("change", sync);
  dialog("Web & app protection on " + a.hostname, [
    h("p", { class: "muted small" }, "Currently: ", webGuardText(a)),
    onOff, opts,
    h("p", { class: "muted small" }, "Blocking uses Windows itself: blocked websites go into a marked section of the hosts file (browsers then cannot open them; browser DNS-over-HTTPS is turned off by policy so they cannot bypass it), C2 addresses get a Windows Firewall rule, and blocked downloads move to the EFD quarantine (restorable from Quarantined files). The user sees an EFD notification for each block. Traffic and page content are never read.")],
    isOn ? "Turn ON and apply" : "Turn OFF", async () => {
      const on = onOff.querySelector("input:checked").value === "on";
      const body = { enabled: on, blockMalicious: mal.checked, blockAdult: adult.checked, killMalware: kill.checked, blockAnonymizers: anon.checked, downloads: dl.value };
      const r = await api("POST", "/api/agents/" + encodeURIComponent(a.id) + "/actions/webguard", body);
      toast("Web & app protection " + (on ? "ON" : "OFF") + " sent to " + a.hostname + " (job " + r.jobId + "). It applies within a few seconds.");
      watchJob(r.jobId);
    });
  sync();
}

// ------------------------------------------------------------ threat graph (Endpoints page)

const THREAT_TYPES = {
  app: ["Application", "#a855f7"], browser: ["Browser / website", "#22d3ee"], network: ["Network connection", "#3b82f6"],
  darkweb: ["Darkweb / Tor", "#f43f5e"], file: ["File", "#f59e0b"], registry: ["Registry / autostart", "#10b981"], update: ["Outdated software", "#eab308"],
  ransomware: ["Ransomware", "#ef4444"], c2: ["Botnet / C2", "#fb7185"], crypto: ["Crypto miner / wallet", "#facc15"], ai: ["AI / LLM tool", "#818cf8"],
};
const SEV_RING = { Critical: "#ef4444", High: "#f97316", Medium: "#eab308", Low: "#22c55e", Info: "#94a3b8" };

// Small own-drawn icons, centred on 0,0, about 20 px wide.
function threatGlyph(type) {
  const st = { fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round" };
  const g = svg("g", { class: "glyph" });
  const add = (tag, at) => g.append(svg(tag, Object.assign({}, st, at)));
  switch (type) {
    case "app": add("rect", { x: -9, y: -8, width: 18, height: 16, rx: 2 }); add("line", { x1: -9, y1: -3, x2: 9, y2: -3 }); add("circle", { cx: -6, cy: -5.5, r: 0.6 }); break;
    case "browser": add("circle", { r: 9 }); add("ellipse", { rx: 4, ry: 9 }); add("line", { x1: -9, y1: 0, x2: 9, y2: 0 }); break;
    case "network": add("circle", { cx: 0, cy: -7, r: 2.6 }); add("circle", { cx: -7, cy: 6, r: 2.6 }); add("circle", { cx: 7, cy: 6, r: 2.6 }); add("path", { d: "M-1.3,-4.7 L-5.7,3.7 M1.3,-4.7 L5.7,3.7 M-4.4,6 L4.4,6" }); break;
    case "darkweb": add("path", { d: "M0,-10 C2,-6 8,-3 8,3 C8,8 4,10 0,10 C-4,10 -8,8 -8,3 C-8,-3 -2,-6 0,-10 Z" }); add("path", { d: "M0,-6 C1,-2 4,0 4,4 C4,7 2,8 0,8 C-2,8 -4,7 -4,4 C-4,0 -1,-2 0,-6 Z" }); break;
    case "file": add("path", { d: "M-6,-10 L3,-10 L8,-5 L8,10 L-6,10 Z M3,-10 L3,-5 L8,-5" }); break;
    case "registry": add("rect", { x: -9, y: -9, width: 7.5, height: 7.5 }); add("rect", { x: 1.5, y: -9, width: 7.5, height: 7.5 }); add("rect", { x: -9, y: 1.5, width: 7.5, height: 7.5 }); add("rect", { x: 1.5, y: 1.5, width: 7.5, height: 7.5 }); break;
    case "update": add("path", { d: "M8,-2 A8,8 0 1,0 6,5" }); add("path", { d: "M8,-8 L8,-2 L2,-2" }); break;
    case "ransomware": add("rect", { x: -7, y: -2, width: 14, height: 11, rx: 2 }); add("path", { d: "M-4,-2 L-4,-6 A4,4 0 0,1 4,-6 L4,-2" }); add("line", { x1: 0, y1: 2, x2: 0, y2: 5 }); break;  // padlock
    case "c2": add("circle", { r: 2.5 }); add("path", { d: "M-6,-6 A8.5,8.5 0 0,0 -6,6 M6,-6 A8.5,8.5 0 0,1 6,6 M-9.5,-9.5 A13.5,13.5 0 0,0 -9.5,9.5 M9.5,-9.5 A13.5,13.5 0 0,1 9.5,9.5" }); break;  // beacon
    case "crypto": add("circle", { r: 9 }); add("path", { d: "M-2,-6 L-2,6 M2,-6 L2,6 M-4,-4 L3,-4 A2.5,2.5 0 0,1 3,1 L-4,1 M-4,1 L4,1 A2.5,2.5 0 0,1 4,6 L-4,6" }); break;  // coin
    case "ai": add("rect", { x: -7, y: -7, width: 14, height: 14, rx: 2 }); add("path", { d: "M-3,-7 L-3,-10 M3,-7 L3,-10 M-3,7 L-3,10 M3,7 L3,10 M-7,-3 L-10,-3 M-7,3 L-10,3 M7,-3 L10,-3 M7,3 L10,3" }); add("circle", { r: 2.5 }); break;  // chip
    default: add("circle", { r: 8 }); add("line", { x1: 0, y1: -4, x2: 0, y2: 2 }); add("circle", { cx: 0, cy: 5, r: 0.6 });
  }
  return g;
}
function endpointGlyph() {
  const st = { fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round" };
  return svg("g", { class: "glyph" }, svg("rect", Object.assign({ x: -13, y: -11, width: 26, height: 17, rx: 2 }, st)), svg("path", Object.assign({ d: "M-6,12 L6,12 M0,6 L0,12" }, st)));
}

async function threatGraphCard() {
  let g;
  try { g = await api("GET", "/api/threatgraph"); } catch (e) { return h("div", { class: "card muted" }, "Threat graph unavailable: " + e.message); }
  const ui = state.ui;
  const all = g.threats || [];
  const agents = (g.agents || []).filter((a) => !ui.graphOnline || a.online);
  const typeOk = (t) => !ui.graphTypes.length || ui.graphTypes.includes(t.type);
  const sevOk = (t) => ui.graphSevs.includes(t.severity);
  // the same threat reported again (same type and title) is drawn once per endpoint
  const seen = new Set();
  const threats = all.filter((t) => typeOk(t) && sevOk(t)).filter((t) => { const k = t.agentId + "|" + t.type + "|" + t.title; if (seen.has(k)) return false; seen.add(k); return true; });
  const count = (pred) => all.filter(pred).length;
  const chip = (label, active, onclick, extra, icon, n) => h("button", { class: "tg-chip" + (active ? " on" : "") + (extra ? " " + extra : ""), title: label, onclick },
    icon || null, label, n != null ? h("span", { class: "tg-n" }, n) : null);
  const icon = (k) => { const s0 = svg("svg", { width: 20, height: 20, viewBox: "-12 -12 24 24", class: "tg-leg-ic t-" + k }); s0.append(threatGlyph(k)); return s0; };
  const toggle = (arr, v) => { const i = arr.indexOf(v); if (i >= 0) arr.splice(i, 1); else arr.push(v); };
  const redraw = () => render(true);
  const filters = h("div", { class: "tg-filters" },
    h("div", { class: "tg-row" },
      chip("All threats", !ui.graphTypes.length, () => { ui.graphTypes = []; redraw(); }, "all", null, all.length),
      Object.entries(THREAT_TYPES).map(([k, [label]]) => chip(label, ui.graphTypes.includes(k), () => { toggle(ui.graphTypes, k); redraw(); }, "t-" + k, icon(k), count((t) => t.type === k)))),
    h("div", { class: "tg-row" },
      ["Critical", "High", "Medium"].map((s0) => chip(s0, ui.graphSevs.includes(s0), () => { toggle(ui.graphSevs, s0); if (!ui.graphSevs.length) ui.graphSevs = [s0]; redraw(); }, "sev sev-" + s0, null, count((t) => t.severity === s0))),
      chip("Online endpoints only", ui.graphOnline, () => { ui.graphOnline = !ui.graphOnline; redraw(); }, "online", null, (g.agents || []).filter((a) => a.online).length)));
  const head = h("div", { class: "row" }, h("h2", { class: "grow" }, "Threat graph"), h("span", { class: "muted small" }, threats.length + " shown of " + all.length));
  if (!agents.length) return h("div", { class: "card tgraph" }, head, filters, h("p", { class: "muted" }, ui.graphOnline ? "No endpoint is online right now." : "No endpoints yet."));
  const model = buildGraphModel(agents, threats);
  const kindsOn = ui.graphKinds || (ui.graphKinds = Object.keys(GRAPH_KINDS));
  const kindChips = h("div", { class: "tg-row" },
    h("span", { class: "muted small", style: null }, "Show:"),
    Object.entries(GRAPH_KINDS).filter(([k]) => k !== "endpoint" && k !== "threat").map(([k, [label]]) =>
      chip(label, kindsOn.includes(k), () => { toggle(kindsOn, k); redraw(); }, "gk-" + k, kindIcon(k), model.nodes.filter((n) => n.kind === k).length)),
    chip("Labels", ui.graphLabels !== false, () => { ui.graphLabels = ui.graphLabels === false; redraw(); }, "lbl"));
  const view = graphView(model, kindsOn, ui.graphLabels !== false);
  return h("div", { class: "card tgraph" }, head, filters, kindChips,
    h("p", { class: "muted small" }, "Knowledge graph of what EFD found: endpoints, the threats on them, and what those threats point to (MITRE ATT&CK techniques, malware families and YARA rules, CVEs, websites and programs). Drag any icon to move it (it stays where you drop it; double-click to free it). Drag the background to pan, use the mouse wheel to zoom. Click an icon for details."),
    view);
}

// ------------------------------------------------------------ knowledge graph model and view (EFD's own design)
const GRAPH_KINDS = {
  endpoint: ["Endpoint", "#22d3ee"], threat: ["Threat", "#f97316"], technique: ["ATT&CK technique", "#a3e635"], family: ["Malware / YARA rule", "#f472b6"],
  cve: ["CVE", "#d97706"], site: ["Website / IP", "#38bdf8"], program: ["Program", "#c084fc"], owasp: ["OWASP Top 10", "#2dd4bf"],
};
// ATT&CK technique for live events that do not carry one.
const KIND_TECH = { c2: "T1071 Application Layer Protocol", crypto: "T1496 Resource Hijacking", ai: "T1567 Exfiltration Over Web Service", ransomware: "T1486 Data Encrypted for Impact", darkweb: "T1090.003 Multi-hop Proxy", vpn: "T1090 Proxy", download: "T1105 Ingress Tool Transfer", network: "T1071 Application Layer Protocol" };

function kindGlyph(kind) {
  const st = { fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round" };
  const g = svg("g", { class: "glyph" });
  const add = (tag, at) => g.append(svg(tag, Object.assign({}, st, at)));
  switch (kind) {
    case "technique": add("path", { d: "M0,-10 L8.7,-5 L8.7,5 L0,10 L-8.7,5 L-8.7,-5 Z" }); add("circle", { r: 3 }); break;          // hexagon with a core
    case "family": add("circle", { r: 3 }); add("path", { d: "M0,-3 L0,-10 M2.6,1.5 L8.7,5 M-2.6,1.5 L-8.7,5" }); add("circle", { cx: 0, cy: -10, r: 1.4 }); add("circle", { cx: 8.7, cy: 5, r: 1.4 }); add("circle", { cx: -8.7, cy: 5, r: 1.4 }); break;
    case "cve": add("ellipse", { rx: 5, ry: 7 }); add("path", { d: "M-5,-2 L-9,-4 M5,-2 L9,-4 M-5,3 L-9,5 M5,3 L9,5 M0,-7 L0,7" }); break;  // bug
    case "site": add("circle", { r: 9 }); add("ellipse", { rx: 4, ry: 9 }); add("line", { x1: -9, y1: 0, x2: 9, y2: 0 }); break;
    case "program": add("rect", { x: -9, y: -8, width: 18, height: 16, rx: 2 }); add("path", { d: "M-5,-2 L-2,1 L-5,4 M0,4 L5,4" }); break;
    case "owasp": add("path", { d: "M0,-10 L8,-7 L8,0 C8,5 4,8.5 0,10 C-4,8.5 -8,5 -8,0 L-8,-7 Z" }); add("path", { d: "M-3.5,0 L-1,2.5 L4,-3" }); break;  // shield
    default: add("circle", { r: 8 });
  }
  return g;
}
function kindIcon(k) { const s0 = svg("svg", { width: 20, height: 20, viewBox: "-12 -12 24 24", class: "tg-leg-ic", color: GRAPH_KINDS[k][1] }); s0.append(kindGlyph(k)); return s0; }

function buildGraphModel(agents, threats) {
  const nodes = [], byId = new Map(), edges = [];
  const node = (id, kind, label, extra) => { let n = byId.get(id); if (!n) { n = Object.assign({ id, kind, label, threats: [] }, extra || {}); byId.set(id, n); nodes.push(n); } return n; };
  const edge = (a, b, rel) => { if (a !== b && !edges.some((e) => e.a === a && e.b === b)) edges.push({ a, b, rel }); };
  agents.forEach((a) => node("ep:" + a.id, "endpoint", (a.label ? a.label + " · " : "") + (a.hostname || ""), { agent: a }));
  threats.forEach((t) => {
    const tn = node("t:" + t.key, "threat", t.title || "", { t });
    edge(tn.id, "ep:" + t.agentId, "targets");
    const text = [t.title, t.category, t.evidence, t.path].filter(Boolean).join(" ");
    const tech = t.technique || KIND_TECH[t.type] || (/ransom/i.test(text) ? KIND_TECH.ransomware : "");
    if (tech) { const m = /^(T\d{4}(?:\.\d{3})?)\s*(.*)$/.exec(tech); const n = node("tech:" + (m ? m[1] : tech), "technique", m ? "[" + m[1] + "] " + m[2] : tech); n.threats.push(t); edge(tn.id, n.id, "uses"); }
    (text.match(/CVE-\d{4}-\d{4,7}/gi) || []).slice(0, 4).forEach((c) => { const n = node("cve:" + c.toUpperCase(), "cve", c.toUpperCase()); n.threats.push(t); edge(tn.id, n.id, "exploits"); });
    const yara = /YARA match[^:]*:\s*([^|]+)/i.exec(t.category || "");
    if (yara) yara[1].split(",").map((x) => x.trim()).filter(Boolean).slice(0, 3).forEach((r) => { const n = node("fam:" + r.toLowerCase(), "family", r); n.threats.push(t); edge(tn.id, n.id, "indicates"); });
    const fam = /\b(lockbit|conti|ryuk|revil|sodinokibi|blackcat|alphv|akira|royal|wannacry|stealbit|emotet|trickbot|qakbot|cobalt ?strike|mimikatz|redline|lumma|raccoon|agent ?tesla|asyncrat|njrat|remcos|xmrig|qilin|safepay|play|dragonforce|medusa|blacksuit|interlock|lynx|sinobi|the gentlemen|nightspire|devman|mirai|sliver|havoc)\b/i.exec(text);
    if (fam) { const n = node("fam:" + fam[1].toLowerCase().replace(/\s/g, ""), "family", fam[1]); n.threats.push(t); edge(tn.id, n.id, "indicates"); }
    if (t.owasp) { const id = t.owasp.split(":")[0]; const n = node("owasp:" + id, "owasp", t.owasp.replace(":2025", "")); n.threats.push(t); edge(tn.id, n.id, "OWASP"); }
    if (["browser", "darkweb", "network", "c2", "crypto", "ai"].includes(t.type)) {
      const host = /^(?:https?:\/\/)?([a-z0-9.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})/i.exec((t.title || "").trim());
      if (host) { const n = node("site:" + host[1].toLowerCase(), "site", host[1].toLowerCase()); n.threats.push(t); edge(tn.id, n.id, "contacts"); }
    }
    const prog = /([^\\\/\s|()]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|scr|msi))\b/i.exec(t.source === "web" ? (t.path || "") + " " + (t.title || "") : (t.path || ""));
    if (prog) { const n = node("prog:" + prog[1].toLowerCase(), "program", prog[1]); n.threats.push(t); edge(tn.id, n.id, "involves"); }
  });
  return { nodes, edges, byId };
}

// Force layout (own implementation): nodes repel, links pull, a light pull to the centre. Positions are kept per
// node between live redraws, and a node you drop stays pinned there until you double-click it.
function graphView(model, kindsOn, showLabels) {
  const ui = state.ui, pos = ui.graphPos || (ui.graphPos = {});
  const nodes = model.nodes.filter((n) => n.kind === "endpoint" || n.kind === "threat" || kindsOn.includes(n.kind));
  const ids = new Set(nodes.map((n) => n.id));
  const edges = model.edges.filter((e) => ids.has(e.a) && ids.has(e.b));
  const W = 1200, H = 760;
  const radius = (n) => n.kind === "endpoint" ? 26 : n.kind === "threat" ? 16 : 14;
  const P = new Map();
  nodes.forEach((n, i) => {
    const old = pos[n.id];
    if (old) P.set(n.id, { x: old.x, y: old.y, vx: 0, vy: 0, pin: !!old.pin });
    else {
      const near = edges.find((e) => e.a === n.id && pos[e.b]) || edges.find((e) => e.b === n.id && pos[e.a]);
      const base = near ? pos[near.a === n.id ? near.b : near.a] : { x: W / 2, y: H / 2 };
      const ang = i * 2.399, r = near ? 60 : 120 + 6 * Math.sqrt(i);
      P.set(n.id, { x: base.x + r * Math.cos(ang), y: base.y + r * Math.sin(ang), vx: 0, vy: 0, pin: false });
    }
  });
  const fresh = nodes.filter((n) => !pos[n.id]).length;
  const step = (alpha) => {
    const arr = nodes.map((n) => P.get(n.id));
    for (let i = 0; i < arr.length; i++) for (let j = i + 1; j < arr.length; j++) {
      const a = arr[i], b = arr[j]; let dx = b.x - a.x, dy = b.y - a.y; let d2 = dx * dx + dy * dy || 0.01;
      if (d2 > 360000) continue;
      const f = 7000 * alpha / d2, d = Math.sqrt(d2); dx /= d; dy /= d;
      a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f;
    }
    edges.forEach((e) => {
      const a = P.get(e.a), b = P.get(e.b); const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
      const want = e.rel === "targets" ? 150 : 105, f = (d - want) * 0.04 * alpha;
      a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
    });
    arr.forEach((p) => {
      p.vx += (W / 2 - p.x) * 0.002 * alpha; p.vy += (H / 2 - p.y) * 0.002 * alpha;
      if (!p.pin) { p.x += Math.max(-30, Math.min(30, p.vx)); p.y += Math.max(-30, Math.min(30, p.vy)); }
      p.vx *= 0.6; p.vy *= 0.6;
    });
  };
  for (let k = 0, n = fresh ? (fresh === nodes.length ? 320 : 120) : 0; k < n; k++) step(1 - k / (n + 40));
  const save = () => nodes.forEach((n) => { const p = P.get(n.id); pos[n.id] = { x: p.x, y: p.y, pin: p.pin }; });
  save();

  // ---- drawing
  const vb = ui.graphVB || (ui.graphVB = { x: 0, y: 0, w: W, h: H });
  const root = svg("svg", { viewBox: [vb.x, vb.y, vb.w, vb.h].join(" "), class: "tg-svg kg", role: "img", "aria-label": "Threat knowledge graph" });
  const defs = svg("defs", {}, svg("marker", { id: "kgArrow", viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "7", markerHeight: "7", orient: "auto-start-reverse" },
    svg("path", { d: "M0,0 L10,5 L0,10 z", fill: "#8b7bd8" })));
  const gEdges = svg("g", {}), gNodes = svg("g", {});
  root.append(defs, gEdges, gNodes);
  const lineOf = new Map(), gOf = new Map();
  edges.forEach((e) => {
    const line = svg("line", { class: "kg-link rel-" + e.rel, "marker-end": "url(#kgArrow)" });
    const lbl = showLabels ? svg("text", { class: "kg-rel" }, e.rel) : null;
    gEdges.append(line); if (lbl) gEdges.append(lbl);
    lineOf.set(e, { line, lbl });
  });
  const place = () => {
    edges.forEach((e) => {
      const a = P.get(e.a), b = P.get(e.b), { line, lbl } = lineOf.get(e);
      const na = model.byId.get(e.a), nb = model.byId.get(e.b);
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
      const ra = radius(na) + 2, rb = radius(nb) + 4;
      line.setAttribute("x1", a.x + dx / d * ra); line.setAttribute("y1", a.y + dy / d * ra);
      line.setAttribute("x2", b.x - dx / d * rb); line.setAttribute("y2", b.y - dy / d * rb);
      if (lbl) { lbl.setAttribute("x", (a.x + b.x) / 2); lbl.setAttribute("y", (a.y + b.y) / 2 - 3); }
    });
    nodes.forEach((n) => { const p = P.get(n.id); gOf.get(n.id).setAttribute("transform", "translate(" + p.x + "," + p.y + ")"); });
  };
  nodes.forEach((n) => {
    const r = radius(n);
    let color, ring, glyph, label = n.label, cls = "tg-node kg-node k-" + n.kind;
    if (n.kind === "endpoint") { color = { CRITICAL: "#ef4444", HIGH: "#f97316", MEDIUM: "#eab308" }[n.agent.verdict] || "#22d3ee"; ring = color; glyph = endpointGlyph(); cls += n.agent.online ? " online" : " offline"; }
    else if (n.kind === "threat") { color = (THREAT_TYPES[n.t.type] || ["", "#94a3b8"])[1]; ring = SEV_RING[n.t.severity] || "#94a3b8"; glyph = threatGlyph(n.t.type); cls += " sev-" + n.t.severity; }
    else { color = GRAPH_KINDS[n.kind][1]; ring = color; glyph = kindGlyph(n.kind); }
    if (P.get(n.id).pin) cls += " pinned";
    const short = label.length > 34 ? label.slice(0, 32) + "…" : label;
    const g = svg("g", { class: cls, tabindex: "0", role: "button", color },
      svg("title", {}, GRAPH_KINDS[n.kind][0] + ": " + label + (n.kind === "threat" ? " (" + n.t.severity + ")" : "") + " - drag to move, click for details"),
      svg("circle", { r, class: "tg-bg" }), svg("circle", { r, class: "tg-ring", stroke: ring }), glyph,
      showLabels || n.kind === "endpoint" ? svg("text", { y: r + 13, class: "tg-label" + (n.kind === "endpoint" ? "" : " small") }, short) : null);
    if (n.kind !== "endpoint") g.querySelector(".glyph").setAttribute("transform", "scale(" + (r / 17).toFixed(2) + ")");
    gOf.set(n.id, g); gNodes.append(g);
    // drag (pointer events), click when it did not move
    let drag = null;
    g.addEventListener("pointerdown", (ev) => { ev.stopPropagation(); g.setPointerCapture(ev.pointerId); const p = P.get(n.id); drag = { sx: ev.clientX, sy: ev.clientY, x: p.x, y: p.y, moved: false }; state.graphBusy = true; g.classList.add("dragging"); });
    g.addEventListener("pointermove", (ev) => {
      if (!drag) return;
      const k = vb.w / root.getBoundingClientRect().width;
      const dx = (ev.clientX - drag.sx) * k, dy = (ev.clientY - drag.sy) * k;
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
      const p = P.get(n.id); p.x = drag.x + dx; p.y = drag.y + dy; p.pin = true; place();
    });
    const end = () => {
      if (!drag) return;
      const moved = drag.moved; drag = null; g.classList.remove("dragging"); state.graphBusy = false;
      if (moved) { g.classList.add("pinned"); settle(40); save(); } else openGraphNode(n, model);
    };
    g.addEventListener("pointerup", end); g.addEventListener("pointercancel", end);
    g.addEventListener("dblclick", () => { const p = P.get(n.id); p.pin = false; g.classList.remove("pinned"); settle(60); save(); });
    g.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openGraphNode(n, model); });
  });
  // short animated settle after a drop, so the neighbours make room
  const settle = (n) => { let k = 0; const tick = () => { step(0.35 * (1 - k / n)); place(); if (++k < n) requestAnimationFrame(tick); else save(); }; requestAnimationFrame(tick); };
  place();
  // pan and zoom
  const apply = () => root.setAttribute("viewBox", [vb.x, vb.y, vb.w, vb.h].join(" "));
  let pan = null;
  root.addEventListener("pointerdown", (ev) => { pan = { sx: ev.clientX, sy: ev.clientY, x: vb.x, y: vb.y }; root.setPointerCapture(ev.pointerId); root.classList.add("panning"); state.graphBusy = true; });
  root.addEventListener("pointermove", (ev) => { if (!pan) return; const k = vb.w / root.getBoundingClientRect().width; vb.x = pan.x - (ev.clientX - pan.sx) * k; vb.y = pan.y - (ev.clientY - pan.sy) * k; apply(); });
  const stopPan = () => { pan = null; root.classList.remove("panning"); state.graphBusy = false; };
  root.addEventListener("pointerup", stopPan); root.addEventListener("pointercancel", stopPan);
  root.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const r = root.getBoundingClientRect(), f = ev.deltaY > 0 ? 1.12 : 1 / 1.12;
    const mx = vb.x + (ev.clientX - r.left) / r.width * vb.w, my = vb.y + (ev.clientY - r.top) / r.height * vb.h;
    const nw = Math.max(200, Math.min(W * 4, vb.w * f)), nh = nw * H / W;
    vb.x = mx - (mx - vb.x) * nw / vb.w; vb.y = my - (my - vb.y) * nh / vb.h; vb.w = nw; vb.h = nh; apply();
  }, { passive: false });
  const fit = () => {
    const xs = nodes.map((n) => P.get(n.id).x), ys = nodes.map((n) => P.get(n.id).y);
    const x0 = Math.min(...xs) - 60, x1 = Math.max(...xs) + 60, y0 = Math.min(...ys) - 50, y1 = Math.max(...ys) + 60;
    const w = Math.max(x1 - x0, (y1 - y0) * W / H, 300); vb.w = w; vb.h = w * H / W; vb.x = (x0 + x1) / 2 - vb.w / 2; vb.y = (y0 + y1) / 2 - vb.h / 2; apply();
  };
  // Full screen survives live refreshes (state.ui.graphFull) and Esc returns to the normal view.
  const wrap = h("div", { class: "tg-wrap kg-wrap" + (ui.graphFull ? " full" : "") }, root);
  const fullBtn = h("button", { class: "ghost", title: "Full screen (Esc to exit)", onclick: () => setGraphFull(!ui.graphFull) }, ui.graphFull ? "Exit full screen (Esc)" : "Full screen");
  const exitBtn = h("button", { class: "kg-exit", title: "Back to the normal view (Esc)", onclick: () => setGraphFull(false) }, "Exit full screen (Esc)");
  wrap.append(exitBtn);
  const setGraphFull = (on) => {
    ui.graphFull = !!on;
    wrap.classList.toggle("full", ui.graphFull);
    document.body.classList.toggle("kg-fullscreen", ui.graphFull);
    fullBtn.textContent = ui.graphFull ? "Exit full screen (Esc)" : "Full screen";
    setTimeout(fit, 0);
  };
  document.body.classList.toggle("kg-fullscreen", !!ui.graphFull);
  const tools = h("div", { class: "row kg-tools" },
    h("button", { class: "ghost", onclick: fit }, "Fit to view"),
    h("button", { class: "ghost", onclick: () => { nodes.forEach((n) => delete pos[n.id]); ui.graphVB = null; render(true); } }, "Re-arrange"),
    h("button", { class: "ghost", onclick: () => { nodes.forEach((n) => { P.get(n.id).pin = false; }); gNodes.querySelectorAll(".pinned").forEach((x) => x.classList.remove("pinned")); settle(80); } }, "Unpin all"),
    fullBtn,
    h("span", { class: "muted small grow" }, nodes.length + " objects, " + edges.length + " relationships"),
    Object.entries(GRAPH_KINDS).map(([k, [label]]) => h("span", { class: "tg-leg small" }, kindIcon(k), label)));
  if (!ui.graphVB || fresh === nodes.length) setTimeout(fit, 0);
  return h("div", {}, tools, wrap);
}

// Details for a graph object: threats open their own popup, endpoints open, the rest list their threats.
function openGraphNode(n, model) {
  if (n.kind === "threat") return threatPopup(n.t);
  if (n.kind === "endpoint") return go("endpoint", n.agent.id);
  const list = n.threats;
  const hosts = [...new Set(list.map((t) => t.hostname))];
  dialog(GRAPH_KINDS[n.kind][0] + ": " + n.label, [
    h("p", { class: "muted small" }, list.length + " threat(s) on " + hosts.length + " endpoint(s): " + hosts.join(", ")),
    n.kind === "technique" ? h("p", {}, h("a", { href: "https://attack.mitre.org/techniques/" + (/T\d{4}(\.\d{3})?/.exec(n.label) || [""])[0].replace(".", "/") + "/", target: "_blank", rel: "noopener noreferrer" }, "Open in MITRE ATT&CK")) : null,
    n.kind === "cve" ? h("p", {}, h("a", { href: "https://nvd.nist.gov/vuln/detail/" + n.label, target: "_blank", rel: "noopener noreferrer" }, "Open in NVD")) : null,
    table([["Severity", (t) => sev(t.severity)], ["Endpoint", (t) => t.hostname], ["Threat", (t) => t.title, "wrap"], ["Detail", (t) => t.category, "wrap"]], list, (t) => threatPopup(t))]);
}

// Popup with everything about one threat from the graph.
function threatPopup(t) {
  const kv = (k, v) => v ? h("div", { class: "kv2" }, h("div", { class: "fl" }, k), h("div", { class: "fv" }, v)) : null;
  const f = { agent_id: t.agentId, hostname: t.hostname, indicator: t.title || "", path: t.path || "", evidence: t.evidence || "" };
  const ic = svg("svg", { width: 54, height: 54, viewBox: "-22 -22 44 44", class: "tg-big t-" + t.type, color: (THREAT_TYPES[t.type] || ["", "#94a3b8"])[1] });
  ic.append(svg("circle", { r: 19, class: "tg-bg" }), svg("circle", { r: 19, class: "tg-ring", stroke: SEV_RING[t.severity] || "#94a3b8" }), threatGlyph(t.type));
  const blocked = /^Blocked:/.test(t.category || "");
  dialog((THREAT_TYPES[t.type] || [t.type])[0] + " threat on " + t.hostname, [
    h("div", { class: "row nowrap tg-pop-head" }, ic, h("div", { class: "grow" }, h("div", { class: "tg-pop-title" }, t.title || ""), h("div", { class: "row" }, sev(t.severity),
      t.source === "web" ? h("span", { class: "pill " + (blocked ? "st-done" : "") }, blocked ? "Blocked" : "Detected") : h("span", { class: "pill" }, "Scan finding")))),
    h("div", { class: "kv-grid" },
      kv("Endpoint", t.hostname), kv(t.source === "web" ? "Verdict" : "Category", t.category),
      kv(t.source === "web" ? "Process / source" : "Path", t.path), kv("Evidence", t.evidence), kv("MITRE ATT&CK", t.technique), kv("Advice", t.advice),
      kv("Time", t.time ? new Date(t.time).toLocaleString() + " (" + when(t.time) + ")" : ""),
      kv("Source", t.source === "web" ? "Web & app protection (live)" : "Scan finding")),
    h("div", { class: "row" },
      h("button", { class: "primary", onclick: () => { $("dlg").close(); go("endpoint", t.agentId); } }, "Open endpoint"),
      t.reportId ? h("button", { onclick: () => { $("dlg").close(); reportView(t.reportId); } }, "Open report") : null),
    isViewer() ? null : respondForFinding(f)].filter(Boolean));
}

// Details pane for a threat from the graph or the web & app protection table.
function showThreat(t) {
  t = cleanNulls(t);
  const kv = (k, v) => v ? h("div", { class: "kv" }, h("div", { class: "fl" }, k), h("div", { class: "fv wrap" }, v)) : null;
  const f = { agent_id: t.agentId, hostname: t.hostname, indicator: t.title || "", path: t.path || "", evidence: t.evidence || "" };
  const ic = svg("svg", { width: 44, height: 44, viewBox: "-22 -22 44 44", class: "tg-big t-" + t.type, color: (THREAT_TYPES[t.type] || ["", "#94a3b8"])[1] });
  ic.append(svg("circle", { r: 19, class: "tg-bg" }), svg("circle", { r: 19, class: "tg-ring", stroke: SEV_RING[t.severity] || "#94a3b8" }), threatGlyph(t.type));
  showDetails(
    h("div", { class: "row nowrap" }, ic, h("div", {}, h("h2", {}, (THREAT_TYPES[t.type] || [t.type])[0]), sev(t.severity))),
    kv("Endpoint", t.hostname), kv("Detected", t.title), kv(t.source === "web" ? "Verdict" : "Category", t.category),
    kv(t.source === "web" ? "Process" : "Path", t.path), kv("Evidence", t.evidence), kv("MITRE ATT&CK", t.technique), kv("Advice", t.advice),
    kv("Time", t.time ? when(t.time) : ""),
    kv("Source", t.source === "web" ? "Web & app protection (live)" : "Scan finding"),
    h("div", { class: "row" },
      h("button", { onclick: () => go("endpoint", t.agentId) }, "Open endpoint"),
      t.reportId ? h("button", { onclick: () => reportView(t.reportId) }, "Open report") : null,
      t.eventId && !isViewer() ? h("button", { class: "danger", onclick: () => deleteWebEvents([t]) }, "Delete event") : null),
    isViewer() ? null : respondForFinding(f));
}

// Respond from a finding: offers the actions that fit what the finding points at.
function respondForFinding(f) {
  const a = { id: f.agent_id, hostname: f.hostname || "" };
  const text = [f.indicator, f.path, f.evidence].join(" ");
  const path = (f.path || "").split(" | ")[0].trim();
  const pid = /(?:PID|ProcessId)\s*[=:]?\s*(\d{2,7})/i.exec(text);
  const reg = /\b(HKLM|HKCU|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\s"|;]+/i.exec(text);
  const kids = [];
  const b = (label, fn, cls) => kids.push(h("button", { class: cls || null, onclick: fn }, label));
  if (/^[A-Za-z]:\\/.test(path)) {
    b("Quarantine file", () => respondAction(a, "quarantine-file", [["path", "File", "", path]]));
    b("Delete file", () => respondAction(a, "delete-file", [["path", "File", "", path]]), "danger");
  }
  if (pid) b("Kill process " + pid[1], () => respondAction(a, "kill-process", [["pid", "Process ID", "", pid[1]]]), "danger");
  if (reg) {
    const key = reg[0].replace(/^HKEY_LOCAL_MACHINE/i, "HKLM").replace(/^HKEY_CURRENT_USER/i, "HKCU");
    b("Delete registry entry", () => respondAction(a, "reg-delete", [["key", "Key", "", key], ["valueName", "Value name (empty = whole key)", ""]]), "danger");
  }
  b("Search registry", () => respondAction(a, "reg-search", [["query", "Search for", "", (f.indicator || "").split(/[:\s]/).pop().slice(0, 60)]]));
  b("Isolate endpoint", () => respondAction(a, "isolate"), "danger");
  b("Timeline", () => respondAction(a, "timeline", [["days", "Days back", "", "30"]]));
  return h("div", { class: "card respond" }, h("h3", {}, "Respond"), h("div", { class: "row" }, kids));
}

function jobsTable(list, withHost) {
  const pill = (s) => h("span", { class: "pill " + ({ done: "st-done", failed: "st-open", running: "st-contained" }[s] || "") }, s);
  return table([
    withHost ? ["Endpoint", (j) => j.hostname] : null,
    ["Kind", (j) => (ACTION_INFO[j.kind] || [j.kind])[0]], ["Status", (j) => pill(j.status)],
    ["Requested by", (j) => j.created_by], ["Created", (j) => when(j.created)], ["Finished", (j) => j.finished ? when(j.finished) : ""],
    ["Message", (j) => j.message, "wrap"],
    ["", (j) => j.status === "queued" && !isViewer() ? h("button", { onclick: async (e) => { e.stopPropagation(); await api("POST", "/api/jobs/" + j.id + "/cancel"); render(true); } }, "Cancel")
      : j.report_id ? h("button", { onclick: (e) => { e.stopPropagation(); reportView(j.report_id); } }, "Report")
      : (j.has_result || j.result) ? h("button", { onclick: (e) => { e.stopPropagation(); showJobResult(j.id); } }, "Result") : ""]].filter(Boolean), list);
}

async function showJobResult(id) {
  const j = await api("GET", "/api/jobs/" + id);
  const r = j.result || {};
  const a = { id: j.agent_id, hostname: j.hostname };
  const head = h("div", { class: "row" }, h("h1", { class: "grow" }, (ACTION_INFO[j.kind] || [j.kind])[0] + ": " + j.hostname),
    h("button", { onclick: () => go("endpoint", j.agent_id) }, "Back to endpoint"));
  const facts = h("div", { class: "kv card" },
    h("div", {}, "Status"), h("div", {}, j.status), h("div", {}, "Requested"), h("div", {}, (j.created_by || "") + ", " + when(j.created)),
    h("div", {}, "Finished"), h("div", {}, when(j.finished)), h("div", {}, "Message"), h("div", {}, j.message || ""),
    j.params ? h("div", {}, "Parameters") : null, j.params ? h("div", {}, h("code", {}, JSON.stringify(j.params))) : null);
  let body;
  if (j.kind === "timeline" && r.rows) body = timelineView(r, j.hostname);
  else if (j.kind === "reg-search" && r.items) {
    body = h("div", {}, h("h2", {}, r.items.length + " registry match(es)" + (r.truncated ? " (limit reached)" : "")),
      table([["Key", (x) => h("code", {}, x.Key), "wrap"], ["Value", (x) => x.ValueName], ["Data", (x) => x.Data, "wrap"], ["Match", (x) => x.Match],
        ["", (x) => isViewer() ? "" : h("button", { class: "small-btn danger", onclick: () => respondAction(a, "reg-delete", [["key", "Key", "", x.Key], ["valueName", "Value name (empty = whole key)", "", x.ValueName]]) }, "Delete")]], r.items));
  } else if (j.kind === "list-quarantine" && r.items) {
    body = table([["Id", (x) => h("code", {}, x.id)], ["Original path", (x) => x.originalPath, "wrap"], ["SHA-256", (x) => h("code", {}, x.sha256), "wrap"], ["Quarantined", (x) => x.quarantinedUtc], ["Reason", (x) => x.reason, "wrap"],
      ["", (x) => isViewer() ? "" : h("button", { class: "small-btn", onclick: () => respondAction(a, "restore-file", [["id", "Quarantine id", "", x.id]]) }, "Restore")]], r.items);
  } else if (j.kind === "feeds-update" && r.feeds) {
    body = table([["Feed", (x) => x.feed], ["Downloaded", (x) => x.downloaded ? "yes" : "no"], ["From cache", (x) => x.fromCache ? "yes" : ""], ["Indicators", (x) => x.added], ["Error", (x) => x.error, "wrap"]], r.feeds);
  } else body = h("div", { class: "codebox" }, JSON.stringify(r, null, 2));
  state.sub = true;
  $("main").replaceChildren(h("div", {}, head, facts, body));
}

// Timeline with filters: source, severity, text and a date range.
function timelineView(r, host) {
  const rows = r.rows || [];
  const sources = Array.from(new Set(rows.map((x) => x.Source))).sort();
  const src = h("select", {}, h("option", { value: "" }, "All sources"), sources.map((s) => h("option", { value: s }, s)));
  const sv = h("select", {}, h("option", { value: "" }, "All severities"), ["High", "Medium", "Low", "Info"].map((s) => h("option", { value: s }, s)));
  const q = h("input", { placeholder: "Filter text (process, user, path...)", class: "grow" });
  const from = h("input", { type: "date" }), to = h("input", { type: "date" });
  const holder = h("div", {});
  const draw = () => {
    const t = q.value.trim().toLowerCase();
    const list = rows.filter((x) => (!src.value || x.Source === src.value) && (!sv.value || x.Severity === sv.value) &&
      (!from.value || (x.TimeLocal || "") >= from.value) && (!to.value || (x.TimeLocal || "").slice(0, 10) <= to.value) &&
      (!t || Object.values(x).some((v) => String(v || "").toLowerCase().includes(t))));
    holder.replaceChildren(h("p", { class: "muted small" }, list.length + " of " + rows.length + " events shown" + (r.total > rows.length ? " (the endpoint sent the newest " + rows.length + " of " + r.total + "; all are in " + r.folder + ")" : "")),
      table([["Time (endpoint)", (x) => x.TimeLocal, "nowrap"], ["Source", (x) => x.Source], ["Event", (x) => x.Event], ["Detail", (x) => x.Detail, "wrap"],
        ["Path", (x) => x.Path, "wrap"], ["User", (x) => x.User], ["Severity", (x) => x.Severity && x.Severity !== "Info" ? sev(x.Severity) : (x.Severity || "")]], list.slice(0, 2000)));
  };
  [src, sv, from, to].forEach((x) => (x.onchange = draw)); q.oninput = draw; draw();
  const csv = () => {
    const cols = ["TimeUtc", "TimeLocal", "Source", "Event", "Detail", "Path", "User", "Severity"];
    const esc = (v) => '"' + String(v == null ? "" : v).replace(/"/g, '""') + '"';
    saveBlob(new Blob(["\ufeff" + cols.map(esc).join(",") + "\r\n" + rows.map((x) => cols.map((c) => esc(x[c])).join(",")).join("\r\n")], { type: "text/csv" }), "Timeline_" + host + ".csv");
  };
  return h("div", {}, r.summary ? h("div", { class: "codebox" }, r.summary) : null,
    h("div", { class: "row" }, src, sv, h("span", { class: "muted small" }, "From"), from, h("span", { class: "muted small" }, "to"), to, q, h("button", { onclick: csv }, "Export CSV")), holder);
}

// Schedules (Windows Scheduled Task as SYSTEM) and USB auto-scan for one endpoint.
function policyDialog(a) {
  const p = policyOf(a), sch = (p.schedules || {});
  const freqSel = (cur) => h("select", {}, [["Off", "Off"], ["Hourly", "Hourly"], ["Daily", "Daily"], ["Weekly", "Weekly"], ["TwiceMonthly", "Twice a month (1st and 15th)"]].map(([v, t]) => h("option", { value: v, selected: v === (cur || "Off") ? true : null }, t)));
  const daySel = (cur) => h("select", {}, ["MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"].map((d) => h("option", { value: d, selected: d === (cur || "SUN") ? true : null }, d)));
  const m = sch.Malware || {}, u = sch.Updates || {}, f = sch.Feeds || {};
  const mf = freqSel(m.frequency), mt = h("input", { type: "time", value: m.time || "02:00" }), md = daySel(m.day);
  const ms = h("select", {}, ["Quick", "Full", "None"].map((x) => h("option", { value: x, selected: x === (m.scanType || "Quick") ? true : null }, x)));
  const mp = h("input", { placeholder: "Optional: only this folder or drive, e.g. D:\\Shared", value: m.scanPath || "" });
  const uf = freqSel(u.frequency), ut = h("input", { type: "time", value: u.time || "03:00" });
  const ff = freqSel(f.frequency || "Off"), ft = h("input", { type: "time", value: f.time || "01:00" });
  const usb = h("input", { type: "checkbox" }); usb.checked = !!p.usbScan;
  const confirm = h("input", { placeholder: a.hostname, autocomplete: "off" });
  dialog("Schedules and USB auto-scan: " + a.hostname, [
    h("p", { class: "muted small" }, "Applied on the endpoint as Windows Scheduled Tasks running as SYSTEM with highest privileges. Results go to C:\\EFD_Cases\\Scheduled and are uploaded here."),
    h("h3", {}, "Malware scan"), h("div", { class: "row" }, mf, mt, md, ms), mp,
    h("h3", {}, "App updates check"), h("div", { class: "row" }, uf, ut),
    h("h3", {}, "Threat intel feeds update"), h("div", { class: "row" }, ff, ft),
    h("label", { class: "inline" }, usb, " USB / portable drive auto-scan: scan each newly attached drive, tell the user in the EFD tray icon and report here"),
    h("label", {}, "Type the hostname to confirm", confirm)],
    "Apply", async () => {
      const r = await api("POST", "/api/agents/" + encodeURIComponent(a.id) + "/actions/policy", {
        confirm: confirm.value, usbScan: usb.checked,
        malware: { frequency: mf.value, time: mt.value, day: md.value, scanType: ms.value, scanPath: mp.value.trim() },
        updates: { frequency: uf.value, time: ut.value }, feeds: { frequency: ff.value, time: ft.value } });
      toast("Policy queued for " + a.hostname + " (job " + r.jobId + ")"); watchJob(r.jobId);
    });
}

// ------------------------------------------------------------ users (Admin or read-only Viewer)

async function usersSection(admins, nu, np, mine, msg2) {
  const audit = (await api("GET", "/api/audit")).filter((x) => /^(login|login-failed|setup|password-changed|user-|admin-added)/.test(x.action || "")).slice(0, 200);
  const role = h("select", {}, h("option", { value: "Admin" }, "Admin (full control)"), h("option", { value: "Viewer" }, "Viewer (read-only)"));
  const edit = (u) => {
    const r = h("select", {}, ["Admin", "Viewer"].map((x) => h("option", { value: x, selected: x === u.role ? true : null }, x)));
    const dis = h("input", { type: "checkbox" }); dis.checked = !!u.disabled;
    const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: "Leave empty to keep the password" });
    const me = h("input", { type: "password", autocomplete: "current-password" });
    dialog("Edit user " + u.username, [h("label", {}, "Role", r), h("label", { class: "inline" }, dis, " Disabled (cannot sign in)"),
      h("label", {}, "New password (12+ characters)", pw), h("label", {}, "Your password, to confirm", me),
      h("p", { class: "muted small" }, "The last enabled Admin cannot be demoted, disabled or deleted. A changed user signs in again.")],
      "Save", async () => { await api("POST", "/api/admins/" + u.id, { role: r.value, disabled: dis.checked, password: pw.value, myPassword: me.value }); toast("User " + u.username + " saved"); render(false); });
  };
  const del = (u) => {
    const me = h("input", { type: "password", autocomplete: "current-password" });
    dialog("Delete user " + u.username + "?", [h("p", {}, "The account is removed and its sessions end. The audit log keeps its history."), h("label", {}, "Your password, to confirm", me)],
      "Delete user", async () => { await api("POST", "/api/admins/" + u.id + "/delete", { myPassword: me.value }); toast("User " + u.username + " deleted"); render(false); }, true);
  };
  const viewer = isViewer();
  return h("div", {},
    h("h2", {}, "Users"),
    table([["Username", (a) => a.username + (a.username === state.user ? " (you)" : "")], ["Role", (a) => a.role === "Viewer" ? "Viewer (read-only)" : "Admin"],
      ["Status", (a) => a.disabled ? h("span", { class: "c-crit" }, "Disabled") : "Active"],
      ["Created", (a) => new Date(a.created).toLocaleString()], ["Last sign-in", (a) => when(a.last_login)],
      ["", (a) => viewer ? "" : h("div", { class: "row nowrap" },
        h("button", { class: "small-btn", onclick: () => edit(a) }, "Edit"),
        a.username === state.user ? null : h("button", { class: "small-btn danger", onclick: () => del(a) }, "Delete"))]], admins),
    viewer ? null : h("div", { class: "card" }, h("h2", {}, "Add a user"),
      h("label", {}, "Username", nu), h("label", {}, "Role", role), h("label", {}, "Password (12+ characters)", np), h("label", {}, "Your password, to confirm", mine), msg2,
      h("p", { class: "muted small" }, "Viewers see everything but cannot change anything: the server refuses every change they send (scans, actions, deletions, settings)."),
      h("button", { class: "primary", onclick: async () => {
        msg2.textContent = "";
        try { await api("POST", "/api/admins", { username: nu.value, password: np.value, role: role.value, myPassword: mine.value }); toast("User added"); render(false); }
        catch (e) { msg2.textContent = e.message; } } }, "Add user")),
    h("h3", {}, "Sign-ins and user changes"),
    table([["Time", (x) => new Date(x.time).toLocaleString()], ["Who", (x) => x.actor], ["Event", (x) => x.action], ["User", (x) => x.target], ["Detail", (x) => x.detail, "wrap"], ["From", (x) => x.ip]], audit));
}

// ------------------------------------------------------------ threat intel (Updates page)

async function threatIntelCard() {
  const f = await api("GET", "/api/feeds");
  const key = h("input", { type: "password", autocomplete: "off", placeholder: f.authKeySet ? "(saved; type a new one to replace)" : "optional abuse.ch Auth-Key" });
  const out = h("div", { class: "error" });
  const viewer = isViewer();
  return h("div", { class: "card" }, h("h2", {}, "Threat intel feeds"),
    h("p", { class: "muted small" }, "Endpoints download URLhaus, ThreatFox, MalwareBazaar (recent SHA-256), Feodo Tracker C2 IPs and the Tor exit list into their local IOC store. Scans and the file/URL check use it, also offline. abuse.ch feeds need a free Auth-Key (auth.abuse.ch); without it only Feodo and the Tor list are used. A failing feed never stops a scan."),
    viewer ? null : h("label", {}, "abuse.ch Auth-Key (sent to the endpoints with the update)", key),
    out,
    viewer ? null : h("div", { class: "row" },
      h("button", { onclick: async () => { out.textContent = ""; try { await api("POST", "/api/feeds/push", { authKey: key.value, onlySaveKey: true }); toast("Auth-Key saved"); render(false); } catch (e) { out.textContent = e.message; } } }, "Save key"),
      h("button", { class: "primary", onclick: async () => { out.textContent = ""; try { const r = await api("POST", "/api/feeds/push", key.value ? { authKey: key.value } : {}); toast("Feed update queued on " + r.queued + " endpoint(s)"); render(false); } catch (e) { out.textContent = e.message; } } }, "Update feeds on all endpoints")),
    f.recent.length ? table([["Endpoint", (x) => x.hostname], ["Status", (x) => x.status], ["Finished", (x) => x.finished ? when(x.finished) : ""], ["Result", (x) => x.message, "wrap"],
      ["", (x) => h("button", { class: "small-btn", onclick: () => showJobResult(x.id) }, "Details")]], f.recent) : h("p", { class: "muted small" }, "No feed updates yet."));
}

// ------------------------------------------------------------ wiring

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("#nav a").forEach((a) => a.addEventListener("click", () => go(a.dataset.view)));
  $("refreshBtn").addEventListener("click", () => render(false));
  $("themeBtn").addEventListener("click", () => { const order = ["dark", "light", "slate"]; const cur = document.documentElement.getAttribute("data-theme"); setTheme(order[(order.indexOf(cur) + 1) % order.length]); });
  $("logoutBtn").addEventListener("click", async () => { try { await api("POST", "/api/auth/logout"); } catch { } state.csrf = null; showAuth("login"); });
  $("dlgCancel").addEventListener("click", () => $("dlg").close());
  boot().catch((e) => { document.body.textContent = "Cannot reach the EFD server: " + e.message; });
});

// ============================================================ round 11 (console 1.3.0)
// OWASP Top 10:2025, AI vulnerability assessment, AI analyst settings and the SIEM (search, alerts, detection rules).

const OWASP = [
  ["A01", "Broken Access Control"], ["A02", "Security Misconfiguration"], ["A03", "Software Supply Chain Failures"], ["A04", "Cryptographic Failures"],
  ["A05", "Injection"], ["A06", "Insecure Design"], ["A07", "Authentication Failures"], ["A08", "Software or Data Integrity Failures"],
  ["A09", "Security Logging & Alerting Failures"], ["A10", "Mishandling of Exceptional Conditions"]];
function owaspSelect(v) {
  const s0 = h("select", { title: "OWASP Top 10:2025 category" }, h("option", { value: "" }, "All OWASP categories"),
    OWASP.map(([id, n]) => h("option", { value: id }, id + ":2025 " + n)));
  s0.value = v || "";
  return s0;
}
// Confidence (0-100) from the endpoint: how many independent signals back the finding.
function confTag(f) {
  if (f.confidence == null || f.confidence === "") return "";
  const c = Number(f.confidence);
  return h("span", { class: "conf " + (c >= 70 ? "conf-hi" : c >= 40 ? "conf-mid" : "conf-lo"), title: f.signals || "" }, c + "%");
}
function owaspTag(f) {
  if (!f.owasp) return h("span", { class: "muted" }, "-");
  return h("span", { class: "owtag ow-" + f.owasp, title: f.owaspLabel || f.owasp }, f.owasp);
}
function siemBadge(n) {
  state.siemNew = n;
  const b = $("siemBadge");
  if (b) { b.textContent = n > 99 ? "99+" : String(n); b.classList.toggle("hidden", !n); }
}
const SEV_W = { Critical: 10, High: 5, Medium: 2, Low: 1 };

// ------------------------------------------------------------ OWASP Top 10:2025 heat grid
async function owaspView() {
  const d = await api("GET", "/api/owasp");
  const max = Math.max(1, ...d.categories.map((c) => SEV_W.Critical * c.counts.Critical + SEV_W.High * c.counts.High + SEV_W.Medium * c.counts.Medium + c.counts.Low));
  const heat = (c) => (SEV_W.Critical * c.counts.Critical + SEV_W.High * c.counts.High + SEV_W.Medium * c.counts.Medium + c.counts.Low) / max;
  const openCat = (c) => showDetails(
    h("div", { class: "hl-card" }, h("div", { class: "hl-kicker" }, c.code), h("div", { class: "hl-title" }, c.name)),
    h("p", {}, c.summary),
    h("div", { class: "kv" }, h("div", {}, "On endpoints"), h("div", {}, c.endpoint),
      h("div", {}, "Findings"), h("div", {}, c.total + " on " + c.endpoints + " endpoint(s)"),
      h("div", {}, "Reference"), h("div", {}, h("a", { href: c.url, target: "_blank", rel: "noopener noreferrer" }, "owasp.org " + c.code))),
    c.top.length ? h("div", {}, h("h3", {}, "Most common"), h("ul", { class: "dellist" }, c.top.map((t) => h("li", {}, sev(t.severity), " ", t.indicator, h("span", { class: "muted" }, " x" + t.n))))) : null,
    h("div", { class: "row" }, h("button", { class: "primary", onclick: () => { state.ui.findOwasp = c.id; state.ui.findSev = "all"; go("findings"); } }, "Show these findings"),
      h("button", { onclick: () => { state.ui.siemQ = "owasp:" + c.id + " last:7d"; go("siem"); } }, "Search events")));
  const grid = h("div", { class: "owgrid" }, d.categories.map((c) => {
    const x = heat(c);
    return h("div", { class: "owtile click" + (c.total ? "" : " zero"), tabindex: "0", style: "--heat:" + x.toFixed(3), onclick: () => openCat(c), onkeydown: (e) => { if (e.key === "Enter") openCat(c); } },
      h("div", { class: "owcode" }, c.code), h("div", { class: "owname" }, c.name),
      h("div", { class: "own" }, c.total), h("div", { class: "owsev" },
        ["Critical", "High", "Medium", "Low"].map((s0) => c.counts[s0] ? h("span", { class: "sev sev-" + s0.toLowerCase() }, c.counts[s0]) : null)),
      h("div", { class: "muted small" }, c.endpoints + " endpoint(s)"));
  }));
  const mx = Math.max(1, ...d.matrix.flatMap((m) => Object.values(m.counts)));
  const matrix = d.matrix.length ? h("table", { class: "owmatrix" },
    h("thead", {}, h("tr", {}, h("th", {}, "Endpoint"), OWASP.map(([id, n]) => h("th", { title: id + ":2025 " + n }, id)))),
    h("tbody", {}, d.matrix.map((m) => h("tr", {}, h("td", {}, h("a", { onclick: () => go("endpoint", m.agentId) }, m.hostname)),
      OWASP.map(([id]) => { const n = m.counts[id] || 0; return h("td", { class: "owcell" + (n ? " click" : ""), style: "--heat:" + (n / mx).toFixed(3),
        onclick: n ? () => { state.ui.findOwasp = id; state.ui.findSev = "all"; state.ui.findQ = m.hostname; go("findings"); } : null }, n || ""); }))))) : h("div", { class: "empty card" }, "No findings yet.");
  return h("div", {}, h("h1", {}, d.edition),
    h("p", { class: "muted" }, "Every finding from the latest report of each endpoint, mapped to the OWASP Top 10:2025 next to MITRE ATT&CK. OWASP is written for applications; EFD applies each category to what it means on an endpoint (click a tile). " + (d.unmapped ? d.unmapped + " findings have no OWASP category." : "")),
    grid, h("h2", {}, "Endpoints by category"), h("div", { class: "card scrollx" }, matrix));
}

// ------------------------------------------------------------ AI vulnerability assessment
function spark(points) {
  if (!points || points.length < 2) return h("span", { class: "muted small" }, points && points.length ? "1 run" : "");
  const w = 90, hh = 22, xs = (i) => (i / (points.length - 1)) * w, ys = (v) => hh - (v / 100) * hh;
  const d0 = points.map((p, i) => (i ? "L" : "M") + xs(i).toFixed(1) + "," + ys(p.s).toFixed(1)).join(" ");
  return svg("svg", { width: w, height: hh, class: "spark", viewBox: "0 0 " + w + " " + hh }, svg("path", { d: d0, fill: "none", stroke: "currentColor", "stroke-width": "1.6" }));
}
function scoreBar(score, grade, r) {
  if (score == null) {
    // Why there is no score: running, failed, or never assessed (an AI summary alone is not an assessment).
    const st = r && r.jobStatus;
    if (st === "queued" || st === "dispatched" || st === "running") return h("span", { class: "tag run" }, "assessing... (2-5 min)");
    if (st === "failed") return h("span", { class: "tag bad", title: r.jobMessage || "" }, "last run failed: " + String(r.jobMessage || "").slice(0, 70));
    return h("span", { class: "muted" }, "not assessed: click Run");
  }
  const cls = score >= 90 ? "g-a" : score >= 75 ? "g-b" : score >= 60 ? "g-c" : score >= 40 ? "g-d" : "g-f";
  return h("span", { class: "score " + cls }, h("span", { class: "scorebar" }, h("i", { style: "width:" + score + "%" })), h("b", {}, score), h("span", { class: "grade" }, grade || ""));
}
function runAssessment(a) {
  const confirm = h("input", { placeholder: a.hostname, autocomplete: "off" });
  dialog("Run a vulnerability assessment on " + a.hostname, [
    h("p", { class: "muted" }, "Read-only and local to the endpoint: missing patches, unsupported Windows, outdated apps, Defender and firewall, SMB/RDP/LLMNR, BitLocker and TLS, LSA protection, accounts and shares, listening services and logging. Nothing is exploited and no other computer is contacted. Takes 2 to 5 minutes."),
    h("label", {}, "Type the hostname to confirm", confirm)],
    "Run assessment", async () => {
      await api("POST", "/api/agents/" + encodeURIComponent(a.agentId || a.id) + "/jobs", { kind: "assess", confirm: confirm.value });
      toast("Assessment queued for " + a.hostname); render(true);
    });
}
async function summarize(agentId, label) {
  const box = h("div", { class: "codebox" }, "Working...");
  showDetails(h("h3", {}, "AI analyst: " + label), box);
  try {
    const r = await api("POST", "/api/ai/summarize", { agentId: agentId || "" });
    box.textContent = r.text;
    $("details").append(h("p", { class: "muted small" }, r.provider === "built-in" ? "Built-in analyst (no AI provider" + (r.note ? ": " + r.note : " configured") + ")." : "Written by " + r.provider + " " + r.model + (r.provider === "claude" ? " from redacted findings." : " on your network.")));
  } catch (e) { box.textContent = e.message; }
}
async function assessmentView() {
  const [d, ai] = await Promise.all([api("GET", "/api/assessment"), api("GET", "/api/ai/settings")]);
  const prov = { none: "built-in analyst only", ollama: "Ollama (local)", "openai-compatible": "LM Studio / OpenAI-compatible (local)", claude: "Claude API (" + ai.claudeModel + ", redacted)" }[ai.provider] || ai.provider;
  const rows = d.endpoints.slice().sort((a, b) => (a.score ?? 101) - (b.score ?? 101));
  return h("div", {},
    h("div", { class: "row" }, h("h1", { class: "grow" }, "Vulnerability assessment"),
      h("button", { class: "glow", onclick: () => summarize("", "all endpoints") }, "Summarize all endpoints")),
    h("div", { class: "tiles" },
      h("div", { class: "tile" }, h("div", { class: "n" }, d.fleetScore == null ? "-" : d.fleetScore), h("div", { class: "l" }, "Fleet score (average of " + d.assessed + " assessed)")),
      h("div", { class: "tile" }, h("div", { class: "n" }, rows.filter((r) => r.score != null && r.score < 60).length), h("div", { class: "l" }, "Endpoints below 60")),
      h("div", { class: "tile" }, h("div", { class: "n" }, d.endpoints.length - d.assessed), h("div", { class: "l" }, "Not assessed yet"))),
    h("p", { class: "muted small" }, "EFD's own AI-assisted assessment: read-only checks on each endpoint, scored 0-100 and mapped to OWASP Top 10:2025. The summary is written by: ", h("b", {}, prov), ". ", h("a", { onclick: () => go("settings") }, "Change in Settings"), "."),
    table([["Endpoint", (r) => r.hostname + (r.label ? " (" + r.label + ")" : "")], ["Score", (r) => scoreBar(r.score, r.grade, r)], ["Trend", (r) => spark(r.trend)],
      ["Critical", (r) => r.critical ?? ""], ["High", (r) => r.high ?? ""], ["Medium", (r) => r.medium ?? ""], ["Assessed", (r) => r.received ? when(r.received) : ""],
      ["", (r) => h("div", { class: "row nowrap", onclick: (e) => e.stopPropagation() },
        isViewer() ? null : h("button", { class: "small-btn", onclick: () => runAssessment(r) }, "Run"),
        h("button", { class: "small-btn", onclick: () => summarize(r.agentId, r.hostname) }, "Summarize"),
        r.reportId ? h("button", { class: "small-btn glow", onclick: () => go("assessReport", r.agentId), title: "Full assessment report: explanation, percentages, every finding, recommendations and conclusion (export PDF or HTML)" }, "Full report") : null,
        r.reportId ? h("button", { class: "small-btn", onclick: () => reportView(r.reportId) }, "Findings") : null)]],
      rows, (r) => r.reportId ? go("assessReport", r.agentId)
        : r.aiSummary ? showDetails(h("h3", {}, "Last AI summary: " + r.hostname), h("p", { class: "muted small" }, when(r.aiSummaryAt)),
            h("p", { class: "note" }, r.hostname + " has no vulnerability assessment yet, so it has no score. This AI summary covers its threat findings (darkweb, malware, threat hunt). Click Run to assess it; the full report then opens from this row."),
            h("div", { class: "codebox" }, r.aiSummary))
        : summarize(r.agentId, r.hostname)),
    h("p", { class: "muted small" }, "Click an assessed endpoint (or Full report) for the deep report: explanation, score breakdown in percentages, OWASP share, check coverage, every finding with its fix, prioritised recommendations and conclusion. Export it as PDF or HTML."));
}

// ------------------------------------------------------------ AI analyst settings (Settings page)
async function aiSettingsCard() {
  const s = await api("GET", "/api/ai/settings");
  const ro = isViewer();
  const prov = h("select", { disabled: ro },
    h("option", { value: "none" }, "None: built-in analyst only (nothing leaves the console)"),
    h("option", { value: "ollama" }, "Ollama on your network (recommended)"),
    h("option", { value: "openai-compatible" }, "LM Studio or another OpenAI-compatible local server"),
    h("option", { value: "claude" }, "Claude API (Anthropic, cloud) - redacted findings only"));
  prov.value = s.provider;
  const ep = h("input", { value: s.endpoint, placeholder: "http://127.0.0.1:11434", disabled: ro });
  const model = h("input", { value: s.model, placeholder: "llama3.1", disabled: ro });
  const key = h("input", { type: "password", autocomplete: "off", disabled: ro, placeholder: s.keySet ? "saved (leave empty to keep)" : "API key" });
  const redact = h("input", { type: "checkbox", disabled: ro }); redact.checked = s.redact;
  const err = h("div", { class: "error" });
  const keyRow = h("label", {}, "API key (stored on the console server only, never shown again)", key);
  const sync = () => {
    const p = prov.value;
    ep.placeholder = p === "openai-compatible" ? "http://127.0.0.1:1234" : "http://127.0.0.1:11434";
    model.placeholder = p === "claude" ? s.claudeModel : p === "openai-compatible" ? "local-model" : "llama3.1";
    keyRow.classList.toggle("hidden", !(p === "claude" || p === "openai-compatible"));
    ep.parentElement && ep.parentElement.classList.toggle("hidden", p === "claude" || p === "none");
    if (p === "claude") { redact.checked = true; redact.disabled = true; } else redact.disabled = ro;
  };
  prov.onchange = sync;
  const card = h("div", { class: "card" }, h("h2", {}, "AI analyst"),
    h("p", { class: "muted small" }, "Writes the plain-English summary of assessments and findings. A local model keeps all data on your network. The Claude API is optional: host names, user names, IP and e-mail addresses are replaced before anything is sent. The analyst only summarises and prioritises fixes; it never runs anything on endpoints."),
    h("label", {}, "Provider", prov), h("label", {}, "Server address", ep), h("label", {}, "Model", model), keyRow,
    h("label", { class: "inline" }, redact, "Redact host names, users, IPs and e-mails (always on for the Claude API)"),
    s.updated ? h("p", { class: "muted small" }, "Saved " + when(s.updated) + (s.updatedBy ? " by " + s.updatedBy : "")) : null, err,
    ro ? null : h("div", { class: "row" },
      h("button", { class: "primary", onclick: async () => {
        err.textContent = "";
        try { await api("POST", "/api/ai/settings", { provider: prov.value, endpoint: ep.value, model: model.value, apiKey: key.value, redact: redact.checked }); toast("AI analyst saved"); render(false); }
        catch (e) { err.textContent = e.message; } } }, "Save"),
      s.keySet ? h("button", { class: "ghost", onclick: async () => { await api("POST", "/api/ai/settings", { provider: prov.value, endpoint: ep.value, model: model.value, clearKey: true, redact: redact.checked }); toast("API key removed"); render(false); } }, "Remove saved key") : null));
  queueMicrotask(sync);
  return card;
}

// ------------------------------------------------------------ SIEM search and timeline
const SIEM_RANGES = [["15m", "15 min"], ["1h", "1 hour"], ["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"]];
function histogram(hist) {
  const b = hist.buckets || [];
  if (!b.length) return h("div", { class: "muted small" }, "No events in this range.");
  const W = 900, H = 90, max = Math.max(1, ...b.map((x) => Object.values(x.counts).reduce((a, c) => a + c, 0)));
  const bw = Math.max(2, Math.min(40, W / b.length - 2));
  const g = svg("svg", { class: "hist", viewBox: "0 0 " + W + " " + (H + 16), preserveAspectRatio: "none" });
  b.forEach((x, i) => {
    let y = H; const cx = (i * W) / b.length;
    ["Info", "Low", "Medium", "High", "Critical"].forEach((s0) => {
      const n = x.counts[s0] || 0; if (!n) return;
      const hh = (n / max) * (H - 4); y -= hh;
      g.append(svg("rect", { x: cx.toFixed(1), y: y.toFixed(1), width: bw.toFixed(1), height: hh.toFixed(1), class: "hb-" + s0.toLowerCase() }, svg("title", {}, x.t + (hist.unit === "hour" ? ":00" : "") + " UTC - " + s0 + ": " + n)));
    });
  });
  g.append(svg("text", { x: 0, y: H + 13, class: "hist-l" }, b[0].t.replace("T", " ") + (hist.unit === "hour" ? ":00" : "")));
  g.append(svg("text", { x: W, y: H + 13, class: "hist-l", "text-anchor": "end" }, b[b.length - 1].t.replace("T", " ") + (hist.unit === "hour" ? ":00" : "")));
  return g;
}
function siemEventDetails(e) {
  showDetails(
    h("div", { class: "hl-card hl-" + String(e.severity || "info").toLowerCase() }, h("div", { class: "hl-kicker" }, (e.source + " / " + (e.kind || "")).toUpperCase()), h("div", { class: "hl-title" }, e.title || ""),
      e.detail ? h("div", { class: "hl-path" }, e.detail) : null),
    h("div", { class: "kv" }, h("div", {}, "Time"), h("div", {}, new Date(e.time).toLocaleString()),
      h("div", {}, "Severity"), h("div", {}, sev(e.severity)), h("div", {}, "Endpoint"), h("div", {}, e.host || ""),
      h("div", {}, "Category"), h("div", {}, e.category || ""), e.actor ? h("div", {}, "User") : null, e.actor ? h("div", {}, e.actor) : null,
      h("div", {}, "OWASP"), h("div", {}, e.owasp ? e.owasp + ":2025 " + (OWASP.find((o) => o[0] === e.owasp) || ["", ""])[1] : "-")),
    h("div", { class: "row" },
      e.host ? h("button", { onclick: () => { state.ui.siemQ = "host:\"" + e.host + "\" last:24h"; render(false); } }, "Events on this endpoint") : null,
      e.agent_id ? h("button", { onclick: () => go("endpoint", e.agent_id) }, "Open endpoint") : null));
}
async function siemView() {
  const ui = state.ui;
  if (ui.siemQ == null) ui.siemQ = "sev>=medium last:24h";
  const q = h("input", { class: "grow mono", value: ui.siemQ, spellcheck: "false", placeholder: "host:LAPT0P sev>=high kind:c2 OR cat:Ransomware last:24h \"exact phrase\" -excluded" });
  const run = () => { ui.siemQ = q.value; render(false); };
  q.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  const setRange = (r) => { q.value = (q.value.replace(/\blast:\S+/g, "").trim() + " last:" + r).trim(); run(); };
  let d, err = null;
  const [saved] = await Promise.all([api("GET", "/api/siem/saved").catch(() => [])]);
  try { d = await api("GET", "/api/siem/events?limit=500&q=" + encodeURIComponent(ui.siemQ)); } catch (e) { err = e.message; }
  const cur = (/\blast:(\S+)/.exec(ui.siemQ) || [])[1] || "24h";
  const rows = d ? d.events : [];
  return h("div", {},
    h("div", { class: "page-head" },
    h("div", { class: "row" }, h("h1", { class: "grow" }, "SIEM search"),
      h("button", { onclick: () => go("siemAlerts") }, "Alert queue"), h("button", { onclick: () => go("siemRules") }, "Detection rules")),
    h("div", { class: "card" },
      h("div", { class: "row" }, q, h("button", { class: "primary", onclick: run }, "Search"),
        h("button", { class: "ghost", title: "Save this search", onclick: () => {
          const n = h("input", { maxlength: "80" });
          dialog("Save search", [h("label", {}, "Name", n), h("code", {}, q.value)], "Save", async () => { await api("POST", "/api/siem/saved", { name: n.value, query: q.value }); toast("Search saved"); render(false); });
        } }, "Save")),
      h("div", { class: "row" }, h("span", { class: "muted small" }, "Range:"),
        SIEM_RANGES.map(([v, t]) => h("button", { class: "tg-chip" + (cur === v ? " on" : ""), onclick: () => setRange(v) }, t)),
        h("span", { class: "grow" }),
        saved.map((s0) => h("span", { class: "savedq" }, h("a", { title: s0.query, onclick: () => { ui.siemQ = s0.query; render(false); } }, s0.name),
          isViewer() ? null : h("button", { class: "x", title: "Delete saved search", onclick: async () => { await api("POST", "/api/siem/saved/" + s0.id + "/delete"); render(false); } }, "x")))),
      h("p", { class: "muted small ph-help" }, "Fields: host: sev: (sev>=high) cat: kind: source:finding|web|audit|job owasp:A08 actor: last:15m|24h|7d. Words search title, detail, category and host; \"quotes\" for phrases, -word to exclude, OR between groups."),
      d ? h("div", { class: "row ph-count" }, h("b", { class: "grow" }, d.total + " events"), h("span", { class: "muted small" }, d.ms + " ms")) : null)),
    err ? h("div", { class: "error" }, err) : h("div", { class: "card" },
      h("div", { class: "row" }, h("b", { class: "grow" }, d.total + " events"), h("span", { class: "muted small" }, d.ms + " ms, " + d.histogram.unit + "ly buckets (UTC)")),
      histogram(d.histogram)),
    d ? table([["Time", (e) => h("span", { class: "nowrap" }, new Date(e.time).toLocaleString())], ["Severity", (e) => sev(e.severity)], ["Source", (e) => h("span", { class: "pill src-" + e.source }, e.source)],
      ["Endpoint", (e) => e.host || ""], ["Kind", (e) => e.kind || ""], ["Event", (e) => e.title || "", "wrap"], ["OWASP", (e) => owaspTag(e), "nowrap"]], rows, siemEventDetails) : null,
    d && d.total > rows.length ? h("p", { class: "muted small" }, "Showing the newest " + rows.length + " of " + d.total + ". Narrow the search to see older events.") : null);
}

// ------------------------------------------------------------ SIEM alert queue
const ALERT_STATUSES = ["New", "Acknowledged", "Investigating", "Closed"];
async function siemAlerts() {
  const ui = state.ui;
  ui.alertStatus = ui.alertStatus || "open";
  const d = await api("GET", "/api/siem/alerts?status=" + encodeURIComponent(ui.alertStatus));
  siemBadge(d.counts.New || 0);
  const selected = ui.alertSel || (ui.alertSel = new Set());
  const ids = new Set(d.alerts.map((a) => a.id));
  [...selected].forEach((id) => { if (!ids.has(id)) selected.delete(id); });
  const update = async (list, body) => {
    await api("POST", "/api/siem/alerts/update", Object.assign({ ids: list }, body));
    toast(list.length + " alert(s) updated"); selected.clear(); render(true);
  };
  const noteDialog = (list) => {
    const t = h("textarea", { rows: "4", maxlength: "2000" });
    dialog("Add a note to " + list.length + " alert(s)", [t], "Add note", () => update(list, { note: t.value }));
  };
  const openAlert = (a) => showDetails(
    h("div", { class: "hl-card hl-" + String(a.severity).toLowerCase() }, h("div", { class: "hl-kicker" }, "ALERT #" + a.id + " - " + a.status.toUpperCase()), h("div", { class: "hl-title" }, a.rule_name), h("div", { class: "hl-path" }, a.title)),
    h("div", { class: "kv" }, h("div", {}, "Severity"), h("div", {}, sev(a.severity)), h("div", {}, "Endpoint"), h("div", {}, a.hostname || ""),
      h("div", {}, "First seen"), h("div", {}, new Date(a.first_seen).toLocaleString()), h("div", {}, "Last seen"), h("div", {}, new Date(a.last_seen).toLocaleString()),
      h("div", {}, "Hits"), h("div", {}, a.hits), h("div", {}, "Assignee"), h("div", {}, a.assignee || h("span", { class: "muted" }, "unassigned")),
      h("div", {}, "OWASP"), h("div", {}, a.owaspLabel || "-"),
      h("div", {}, "MITRE ATT&CK"), h("div", {}, a.technique ? h("a", { href: a.techniqueUrl, target: "_blank", rel: "noopener noreferrer" }, a.technique) : "-")),
    h("div", { class: "muted" }, "Evidence"), h("div", { class: "codebox" }, a.detail || ""),
    a.notes ? h("div", {}, h("div", { class: "muted" }, "Notes"), h("div", { class: "codebox" }, a.notes)) : null,
    isViewer() ? null : h("div", { class: "row" }, ALERT_STATUSES.filter((s0) => s0 !== a.status).map((s0) => h("button", { class: s0 === "Closed" ? "danger" : null, onclick: () => update([a.id], { status: s0 }) }, s0 === "Closed" ? "Close" : s0)),
      h("button", { onclick: () => update([a.id], { assignee: state.user }) }, "Assign to me"), h("button", { onclick: () => noteDialog([a.id]) }, "Add note")),
    h("div", { class: "row" }, a.hostname ? h("button", { onclick: () => { state.ui.siemQ = "host:\"" + a.hostname.split(",")[0] + "\" last:24h"; go("siem"); } }, "Search events") : null,
      a.agent_id ? h("button", { onclick: () => go("endpoint", a.agent_id) }, "Open endpoint") : null));
  const filters = h("div", { class: "row" }, [["open", "Open"], ...ALERT_STATUSES.map((s0) => [s0, s0]), ["all", "All"]].map(([v, t]) =>
    h("button", { class: "tg-chip" + (ui.alertStatus === v ? " on" : ""), onclick: () => { ui.alertStatus = v; selected.clear(); render(false); } }, t,
      h("span", { class: "tg-n" }, v === "open" ? (d.counts.New || 0) + (d.counts.Acknowledged || 0) + (d.counts.Investigating || 0) : v === "all" ? Object.values(d.counts).reduce((a, c) => a + c, 0) : d.counts[v] || 0))));
  const list = [...selected];
  const bar = selected.size && !isViewer() ? h("div", { class: "selbar" }, h("b", {}, selected.size + " selected"),
    h("button", { onclick: () => update(list, { status: "Acknowledged" }) }, "Acknowledge"), h("button", { onclick: () => update(list, { status: "Investigating" }) }, "Investigating"),
    h("button", { class: "danger", onclick: () => update(list, { status: "Closed" }) }, "Close"), h("button", { onclick: () => update(list, { assignee: state.user }) }, "Assign to me"),
    h("button", { onclick: () => noteDialog(list) }, "Add note"), h("button", { class: "ghost", onclick: () => { selected.clear(); render(true); } }, "Clear")) : null;
  const head = h("input", { type: "checkbox", "aria-label": "Select all alerts" });
  head.checked = d.alerts.length > 0 && selected.size === d.alerts.length;
  head.onchange = () => { head.checked ? d.alerts.forEach((a) => selected.add(a.id)) : selected.clear(); render(true); };
  const tbl = d.alerts.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", { class: "cb" }, head), ["Severity", "Status", "Rule", "Endpoint", "What happened", "Hits", "Last seen", "Assignee"].map((c) => h("th", {}, c)))),
    h("tbody", {}, d.alerts.map((a) => {
      const cb = h("input", { type: "checkbox" }); cb.checked = selected.has(a.id);
      cb.onchange = () => { cb.checked ? selected.add(a.id) : selected.delete(a.id); render(true); };
      return h("tr", { class: "click" + (selected.has(a.id) ? " selected" : ""), onclick: () => openAlert(a) },
        h("td", { class: "cb", onclick: (e) => e.stopPropagation() }, cb), h("td", {}, sev(a.severity)), h("td", {}, h("span", { class: "pill al-" + a.status.toLowerCase() }, a.status)),
        h("td", {}, a.rule_name), h("td", { class: "wrap" }, a.hostname || ""), h("td", { class: "wrap" }, a.title), h("td", {}, a.hits), h("td", { class: "nowrap" }, when(a.last_seen)), h("td", {}, a.assignee || ""));
    }))) : h("div", { class: "empty card" }, ui.alertStatus === "open" ? "No open alerts. The detection rules run within a second of new endpoint data." : "No alerts.");
  return h("div", {}, h("div", { class: "row" }, h("h1", { class: "grow" }, "SIEM alerts"), h("button", { onclick: () => go("siemRules") }, "Detection rules"), h("button", { onclick: () => go("siem") }, "Search events")),
    h("p", { class: "muted small" }, "Alerts are raised by the correlation rules from scan findings, live protection events, scan jobs and the audit log. A repeat of the same rule on the same endpoint updates the open alert instead of raising a new one."),
    filters, bar, tbl);
}

// ------------------------------------------------------------ SIEM detection rules
async function siemRules() {
  const d = await api("GET", "/api/siem/rules");
  const rules = state.ui.rulesDraft || d.rules.map((r) => Object.assign({}, r));
  const ro = isViewer();
  const dirty = !!state.ui.rulesDraft;
  const ret = h("input", { type: "number", min: "7", max: "3650", value: state.ui.retDraft ?? d.retentionDays, disabled: ro, style: "width:90px" });
  ret.oninput = () => { state.ui.retDraft = ret.value; state.ui.rulesDraft = rules; };
  const err = h("div", { class: "error" });
  const mark = () => { state.ui.rulesDraft = rules; render(false); };
  const edit = (r, isNew) => {
    const f = {
      id: h("input", { value: r.id || "", disabled: !isNew, placeholder: "my-rule" }), name: h("input", { value: r.name || "" }),
      type: h("select", {}, ["match", "threshold", "sequence", "spread"].map((t) => h("option", { value: t }, t))),
      severity: h("select", {}, ["Critical", "High", "Medium", "Low"].map((t) => h("option", { value: t }, t))),
      query: h("input", { class: "mono", value: r.query || "" }), query2: h("input", { class: "mono", value: r.query2 || "" }),
      count: h("input", { type: "number", min: "1", value: r.count || 1 }), windowMinutes: h("input", { type: "number", min: "1", value: r.windowMinutes || 60 }),
      groupBy: h("select", {}, ["host", "actor", "title"].map((t) => h("option", { value: t }, t))),
      owasp: owaspSelect(r.owasp || ""), technique: h("input", { value: r.technique || "", placeholder: "T1486" }), description: h("input", { value: r.description || "" }),
    };
    f.type.value = r.type || "threshold"; f.severity.value = r.severity || "High"; f.groupBy.value = r.groupBy || "host";
    dialog(isNew ? "New detection rule" : "Edit rule: " + r.name, [
      h("label", {}, "Id", f.id), h("label", {}, "Name", f.name),
      h("div", { class: "row" }, h("label", { class: "grow" }, "Type", f.type), h("label", { class: "grow" }, "Severity", f.severity), h("label", { class: "grow" }, "Group by", f.groupBy)),
      h("p", { class: "muted small" }, "match: any matching event. threshold: at least Count events per group in the window. sequence: the first query, then the second, on the same endpoint. spread: the same event title on at least Count endpoints."),
      h("label", {}, "Query (SIEM search syntax)", f.query), h("label", {}, "Second query (sequence only)", f.query2),
      h("div", { class: "row" }, h("label", { class: "grow" }, "Count", f.count), h("label", { class: "grow" }, "Window (minutes)", f.windowMinutes)),
      h("div", { class: "row" }, h("label", { class: "grow" }, "OWASP", f.owasp), h("label", { class: "grow" }, "ATT&CK technique", f.technique)),
      h("label", {}, "Description", f.description)],
      isNew ? "Add rule" : "Apply", () => {
        const o = { id: f.id.value.trim(), name: f.name.value.trim(), type: f.type.value, severity: f.severity.value, query: f.query.value.trim(), query2: f.query2.value.trim(),
          count: Number(f.count.value) || 1, windowMinutes: Number(f.windowMinutes.value) || 60, groupBy: f.groupBy.value, owasp: f.owasp.value, technique: f.technique.value.trim(),
          description: f.description.value.trim(), enabled: r.enabled !== false };
        if (isNew) rules.push(o); else Object.assign(r, o);
        mark();
      });
  };
  return h("div", {},
    h("div", { class: "row" }, h("h1", { class: "grow" }, "Detection rules"), h("button", { onclick: () => go("siemAlerts") }, "Alert queue")),
    h("p", { class: "muted small" }, "Correlation rules written in the SIEM search syntax. They run within a second of new endpoint data (and every 15 seconds). Test a query on the SIEM search page first."),
    h("table", {}, h("thead", {}, h("tr", {}, ["On", "Severity", "Rule", "Type", "Query", "Window", ""].map((c) => h("th", {}, c)))),
      h("tbody", {}, rules.map((r) => {
        const on = h("input", { type: "checkbox", disabled: ro }); on.checked = r.enabled !== false;
        on.onchange = () => { r.enabled = on.checked; mark(); };
        return h("tr", {}, h("td", { class: "cb" }, on), h("td", {}, sev(r.severity)),
          h("td", { class: "wrap" }, h("b", {}, r.name), r.description ? h("div", { class: "muted small" }, r.description) : null),
          h("td", {}, r.type + (r.type === "threshold" || r.type === "spread" ? " >= " + r.count : "") + (r.groupBy !== "host" ? " by " + r.groupBy : "")),
          h("td", { class: "wrap" }, h("code", {}, r.query), r.query2 ? h("div", {}, "then ", h("code", {}, r.query2)) : null),
          h("td", { class: "nowrap" }, r.windowMinutes >= 1440 ? r.windowMinutes / 1440 + " d" : r.windowMinutes >= 60 ? r.windowMinutes / 60 + " h" : r.windowMinutes + " min"),
          h("td", { class: "nowrap" }, ro ? null : h("button", { class: "small-btn", onclick: () => edit(r, false) }, "Edit"),
            h("button", { class: "small-btn", title: "Search with this query", onclick: () => { state.ui.siemQ = r.query + " last:" + r.windowMinutes + "m"; go("siem"); } }, "Test"),
            ro ? null : h("button", { class: "small-btn danger", onclick: () => { rules.splice(rules.indexOf(r), 1); mark(); } }, "Remove")));
      }))),
    h("div", { class: "card" }, h("label", { class: "inline" }, "Keep live events and closed alerts for", ret, "days (the audit log is never trimmed)")),
    err,
    ro ? null : h("div", { class: "row" },
      h("button", { onclick: () => edit({}, true) }, "Add rule"),
      h("button", { class: "primary", disabled: !dirty && state.ui.retDraft == null, onclick: async () => {
        err.textContent = "";
        try { await api("POST", "/api/siem/rules", { rules, retentionDays: Number(ret.value) }); state.ui.rulesDraft = null; state.ui.retDraft = null; toast("Detection rules saved"); render(false); }
        catch (e) { err.textContent = e.message; } } }, "Save rules"),
      dirty ? h("button", { class: "ghost", onclick: () => { state.ui.rulesDraft = null; state.ui.retDraft = null; render(false); } }, "Discard changes") : null,
      h("button", { class: "ghost", onclick: () => dialog("Reset to EFD default rules?", [h("p", {}, "Your rule changes are replaced by the " + "EFD defaults.")], "Reset", async () => {
        await api("POST", "/api/siem/rules", { reset: true }); state.ui.rulesDraft = null; toast("Rules reset"); render(false); }, true) }, "Reset to defaults")));
}


// ------------------------------------------------------------ deep vulnerability assessment report (round 13)
const pct = (v) => (Math.round((v || 0) * 10) / 10) + "%";
const pbar = (v, label) => h("span", { class: "pbar" }, h("span", { class: "pb" }, h("i", { style: "width:" + Math.max(0, Math.min(100, v || 0)) + "%" })), h("span", {}, label || pct(v)));
async function assessmentReportView(agentId) {
  let m;
  try { m = await api("GET", "/api/assessment/" + encodeURIComponent(agentId) + "/report"); }
  catch (e) {
    return h("div", {}, h("div", { class: "row" }, h("button", { class: "ghost", onclick: () => go("assessment") }, "< Vulnerability assessment")),
      h("div", { class: "card" }, h("h2", {}, "No assessment report"), h("p", {}, e.message)));
  }
  const base = "/api/assessment/" + encodeURIComponent(agentId) + "/report";
  const gcol = m.score >= 90 ? "#16a34a" : m.score >= 75 ? "#0891b2" : m.score >= 60 ? "#ca8a04" : m.score >= 40 ? "#ea580c" : "#dc2626";
  const kpi = (n, l) => h("div", { class: "tile" }, h("div", { class: "n" }, n), h("div", { class: "l" }, l));
  const cov = m.coverage;
  const sec = (id, title, ...body) => h("div", { class: "card va-sec", id }, h("h2", {}, title), ...body);
  const openHtml = async () => {
    const r = await apiRaw("GET", base + ".html");
    const url = URL.createObjectURL(await r.blob());
    window.open(url, "_blank"); setTimeout(() => URL.revokeObjectURL(url), 120000);
  };
  return h("div", { class: "va" },
    h("div", { class: "row" }, h("button", { class: "ghost", onclick: () => go("assessment") }, "< Vulnerability assessment"), h("span", { class: "grow" }),
      h("button", { class: "primary glow", onclick: () => downloadPdf("GET", base + ".pdf", undefined, "EFD_Assessment.pdf").catch((e) => toast(e.message, true)) }, "Export PDF"),
      h("button", { class: "glow", onclick: () => downloadPdf("GET", base + ".html", undefined, "EFD_Assessment.html").catch((e) => toast(e.message, true)) }, "Export HTML"),
      h("button", { class: "glow", onclick: () => openHtml().catch((e) => toast(e.message, true)), title: "Opens the printable report in a new tab (Print > Save as PDF)" }, "Open printable"),
      isViewer() ? null : h("button", { onclick: () => runAssessment({ agentId: m.agentId, hostname: m.hostname }) }, "Run again")),
    h("h1", {}, m.title),
    h("p", { class: "muted" }, (m.os || "") + " | collected " + when(m.collected) + " | received " + when(m.received) + " | report #" + m.reportId),
    h("div", { class: "va-hero" },
      h("div", { class: "va-gauge", style: "--p:" + m.score + ";--c:" + gcol }, h("div", {}, h("b", {}, m.score), h("span", {}, "/100"), h("i", {}, "Grade " + m.grade + " - " + m.rating))),
      h("div", { class: "tiles" },
        kpi(m.actionable, "weaknesses found (" + m.pointsLost + " points lost)"),
        kpi(pct(cov.pctPass), "of " + cov.total + " checks passed"),
        kpi(pct(cov.pctCompleted), "assessment coverage"),
        kpi(m.projectedAfterUrgent + "/100", "after fixing Critical + High"),
        kpi(m.projectedAfterAll + "/100", "after fixing everything"))),
    sec("va1", "1. Explanation", m.explanation.map((p) => h("p", {}, p))),
    sec("va2", "2. Score breakdown",
      h("h3", {}, "By severity"),
      table([["Severity", (s) => sev(s.name)], ["Findings", (s) => s.count], ["Share of findings", (s) => pbar(s.pct)], ["Points lost", (s) => s.pointsLost], ["Share of points lost", (s) => pbar(s.pctOfLoss)]], m.severity),
      h("h3", {}, "By assessment area"),
      m.areas.length ? table([["Area", (a) => a.area], ["Findings", (a) => a.count], ["Share", (a) => pbar(a.pct)], ["Points lost", (a) => a.pointsLost], ["Share of loss", (a) => pbar(a.pctOfLoss)], ["Worst", (a) => sev(a.worst)]], m.areas) : h("p", { class: "muted" }, "No weaknesses."),
      m.trend.length > 1 ? h("div", {}, h("h3", {}, "Score trend"), table([["Assessment", (t) => when(t.t)], ["Score", (t) => pbar(t.s, t.s + "/100")]], m.trend)) : null),
    sec("va3", "3. OWASP Top 10:2025",
      table([["Category", (o) => h("span", {}, h("b", {}, o.code), " " + o.name)], ["Findings", (o) => o.count], ["Share", (o) => pbar(o.pct)], ["Worst", (o) => o.count ? sev(o.worst) : ""], ["On an endpoint", (o) => h("span", { class: "small muted" }, o.summary)]], m.owasp)),
    sec("va4", "4. Check coverage",
      h("p", {}, cov.total + " checks: " + cov.pass + " passed (" + pct(cov.pctPass) + "), " + cov.finding + " found a weakness (" + pct(cov.pctFinding) + "), " + cov.skipped + " skipped (" + pct(cov.pctSkipped) + "), " + cov.error + " could not run (" + pct(cov.pctError) + ")."),
      h("div", { class: "va-stack" }, h("i", { class: "ok", style: "width:" + cov.pctPass + "%" }), h("i", { class: "bad", style: "width:" + cov.pctFinding + "%" }), h("i", { class: "skip", style: "width:" + cov.pctSkipped + "%" }), h("i", { class: "err", style: "width:" + cov.pctError + "%" })),
      cov.areas.length ? table([["Area", (a) => a.area], ["Passed", (a) => a.pass], ["Weakness", (a) => a.finding], ["Skipped", (a) => a.skipped], ["Error", (a) => a.error]], cov.areas) : null),
    sec("va5", "5. Recommendations (priority order)",
      m.recommendations.length ? m.recommendations.map((r) => h("div", { class: "va-rec" },
        h("div", { class: "row" }, h("span", { class: "va-pri" }, r.priority), h("b", {}, r.title), h("span", { class: "muted small" }, r.when + " | " + r.count + " finding(s) | +" + r.gain + " points (" + pct(r.pctOfLoss) + " of the loss)")),
        h("p", {}, r.detail),
        h("ol", {}, r.steps.map((st) => h("li", {}, st.fix, h("span", { class: "muted small" }, " (" + st.count + " item(s), +" + st.gain + " points; e.g. " + st.example + ")")))))) : h("p", {}, "No fixes needed from this assessment."),
      h("h3", {}, "Ongoing"), h("ul", {}, m.ongoing.map((o) => h("li", {}, h("b", {}, o.title + ". "), o.detail)))),
    sec("va6", "6. Findings in detail (" + m.findings.length + ")",
      m.findings.length ? m.findings.map((f) => h("div", { class: "va-f sev-b-" + String(f.severity).toLowerCase() },
        h("div", { class: "row" }, h("span", { class: "muted small" }, "#" + f.rank), sev(f.severity), h("b", {}, f.indicator)),
        h("dl", {},
          [["Area", f.area], ["Check", f.check], ["Risk / confidence", [f.risk != null ? "risk " + f.risk + "/100" : "", f.confidence != null ? "confidence " + f.confidence + "%" : ""].filter(Boolean).join(", ")],
           ["Score impact", "-" + f.points + " points"], ["OWASP Top 10:2025", f.owaspLabel], ["MITRE ATT&CK", f.technique], ["Why it matters", f.why],
           ["Evidence", f.evidence, "mono"], ["Location", f.path, "mono"], ["Fix", f.fix], ["Recommended action", f.advice !== f.fix ? f.advice : ""]]
            .filter(([, v]) => v).map(([k, v, c]) => [h("dt", {}, k), h("dd", { class: c || null }, v)])))) : h("p", {}, "No findings.")),
    sec("va7", "7. Passed, skipped and failed checks",
      h("h3", {}, "Passed (" + cov.items.filter((i) => i.result === "Pass").length + ")"),
      h("ul", { class: "va-cols" }, cov.items.filter((i) => i.result === "Pass").map((i) => h("li", {}, "✓ " + i.check))),
      h("h3", {}, "Skipped or could not run"),
      cov.items.some((i) => i.result === "Skipped" || i.result === "Error")
        ? table([["Result", (i) => i.result], ["Check", (i) => i.check], ["Reason", (i) => i.detail, "wrap"]], cov.items.filter((i) => i.result === "Skipped" || i.result === "Error"))
        : h("p", { class: "muted" }, "None: every check ran.")),
    sec("va8", "8. AI analyst",
      m.aiSummary ? [h("p", { class: "muted small" }, "Console AI summary, " + when(m.aiSummaryAt) + " (covers all current findings of the endpoint)."), h("div", { class: "codebox" }, m.aiSummary)] : null,
      m.endpointAi ? [h("p", { class: "muted small" }, "Written on the endpoint during the assessment."), h("div", { class: "codebox" }, m.endpointAi)] : null,
      !m.aiSummary && !m.endpointAi ? h("p", { class: "muted" }, "No AI summary yet.") : null,
      h("button", { onclick: async () => { await summarize(m.agentId, m.hostname); } }, "Summarize now")),
    sec("va9", "9. Conclusion", m.conclusion.map((p) => h("p", {}, p))),
    sec("va10", "10. Method and limits", h("ul", {},
      h("li", {}, "Local and read-only: settings, update history, services, listening ports, shares, accounts and logs of this computer only. Nothing is exploited or changed."),
      h("li", {}, "Score: 100 minus points per finding (Critical 22, High 10, Medium 4, Low 1) x max(50%, confidence); outdated apps x 60%. Grades A 90+, B 75+, C 60+, D 40+, F below 40."),
      h("li", {}, "Percentages: share of this report's findings (severity, area, OWASP), of the points lost, or of the planned checks (coverage)."),
      h("li", {}, "Point in time, not a penetration test. Re-run after changes."))));
}

// ------------------------------------------------------------ Quarantine (round 13)
// Detections held in the EFD Dashboard quarantine of every endpoint. Select rows (click, Ctrl/Shift+click,
// Ctrl+A), Delete removes them permanently from the endpoint's drive, Delete all asks Yes or No first.
// Rows leave the list the moment you confirm; they come back only if the endpoint reports a failure.
async function quarantineView() {
  const d = await api("GET", "/api/quarantine");
  const rows = d.items;
  const selected = state.ui.qSel || (state.ui.qSel = new Set());
  const ids = new Set(rows.map((r) => r.id));
  [...selected].forEach((id) => { if (!ids.has(id)) selected.delete(id); });
  const head = h("input", { type: "checkbox", title: "Select all (Ctrl+A)" });
  const bar = h("div", { class: "selbar" });
  const boxes = [];
  const tb = h("tbody", {});
  const count = h("span", { class: "muted" });
  const hideNow = (list) => {
    const gone = new Set(list.map((x) => x.id));
    boxes.forEach(([, r, tr]) => { if (gone.has(r.id)) tr.remove(); });
    gone.forEach((id) => selected.delete(id));
    for (let i = rows.length - 1; i >= 0; i--) if (gone.has(rows[i].id)) rows.splice(i, 1);
    sync();
  };
  const del = (list, all) => {
    if (!list.length) return toast("There are no quarantined detections to delete.", true);
    const hosts = [...new Set(list.map((x) => x.hostname))];
    dialog(all ? "Delete ALL " + list.length + " quarantined detections?" : list.length === 1 ? "Delete this quarantined detection?" : "Delete " + list.length + " quarantined detections?", [
      h("ul", { class: "dellist" }, list.slice(0, 8).map((x) => h("li", {}, sev(x.severity), " ", h("b", {}, x.indicator), h("span", { class: "muted" }, " on " + x.hostname))),
        list.length > 8 ? h("li", { class: "muted" }, "and " + (list.length - 8) + " more") : null),
      h("p", {}, "EFD removes each one permanently from the drive of " + (hosts.length === 1 ? hosts[0] : hosts.length + " endpoints") + " (browser history entries, hosts-file lines, DNS cache, the file and its quarantined copy) and closes it in the EFD Dashboard. No copy is kept; what was removed goes to the remediation report and the audit log."),
      h("p", {}, h("b", {}, all ? "Do you want to delete all? This cannot be undone." : "Do you want to delete " + (list.length === 1 ? "it" : "them") + "? This cannot be undone."))],
      all ? "Yes, delete all" : "Yes, delete", async () => {
        hideNow(list);   // zero delay: gone from the list at once
        const r = await api("POST", "/api/quarantine/delete", all ? { all: true } : { ids: list.map((x) => x.id) });
        toast("Deleting " + r.count + " detection(s) on " + r.jobs.length + " endpoint(s)");
        r.jobs.forEach((j) => watchJob(j.jobId, 0, () => render(true)));
      }, true);
    $("dlgCancel").textContent = "No";
  };
  const sel = { selected, all() { rows.forEach((r) => selected.add(r.id)); sync(); }, none() { selected.clear(); sync(); }, del() { del(rows.filter((r) => selected.has(r.id)), false); } };
  function sync() {
    boxes.forEach(([cb, r, tr]) => { cb.checked = selected.has(r.id); tr.classList.toggle("selected", cb.checked); });
    head.checked = rows.length > 0 && selected.size === rows.length;
    head.indeterminate = selected.size > 0 && selected.size < rows.length;
    count.textContent = rows.length + " detection(s) in quarantine" + (selected.size ? ", " + selected.size + " selected" : "");
    const picked = rows.filter((r) => selected.has(r.id));
    bar.replaceChildren(
      h("b", {}, picked.length ? picked.length + " selected" : "Nothing selected"),
      isViewer() ? null : h("button", { class: "danger", disabled: picked.length ? null : true, onclick: () => sel.del() }, picked.length ? "Delete " + picked.length + " selected" : "Delete selected"),
      isViewer() ? null : h("button", { class: "danger", disabled: rows.length ? null : true, onclick: () => del(rows.slice(), true) }, "Delete all (" + rows.length + ")"),
      h("button", { onclick: () => sel.all() }, "Select all"),
      h("button", { class: "glow", disabled: picked.length || rows.length ? null : true, onclick: () => exportCsv(picked.length ? picked : rows) }, "Export CSV"),
      h("button", { class: "ghost", onclick: () => sel.none() }, "Clear"),
      h("span", { class: "muted small" }, "Click, Ctrl+click or Shift+click rows; Ctrl+A selects all, Delete removes, Esc clears"));
  }
  head.addEventListener("change", () => (head.checked ? sel.all() : sel.none()));
  for (const r of rows) {
    const cb = h("input", { type: "checkbox", "aria-label": "Select detection" });
    const tr = h("tr", { class: "click" }, h("td", { class: "cb", onclick: (e) => e.stopPropagation() }, cb),
      h("td", {}, sev(r.severity)), h("td", {}, r.hostname), h("td", {}, r.category), h("td", { class: "wrap" }, r.indicator), h("td", { class: "wrap small" }, r.file || ""), h("td", {}, when(r.time)), h("td", { class: "small" }, r.user || ""));
    cb.addEventListener("change", () => { cb.checked ? selected.add(r.id) : selected.delete(r.id); sync(); });
    tr.addEventListener("click", (e) => {
      if (e.shiftKey && selected.size) {
        const idx = rows.indexOf(r), last = rows.findIndex((x) => selected.has(x.id));
        rows.slice(Math.min(idx, last), Math.max(idx, last) + 1).forEach((x) => selected.add(x.id));
      } else if (e.ctrlKey || e.metaKey) selected.has(r.id) ? selected.delete(r.id) : selected.add(r.id);
      else { const only = selected.size === 1 && selected.has(r.id); selected.clear(); if (!only) selected.add(r.id); }
      sync();
      showDetails(h("h3", {}, r.indicator), h("p", {}, sev(r.severity), " ", r.category, " on ", h("b", {}, r.hostname)),
        h("p", { class: "muted small" }, "Quarantined " + when(r.time) + " by " + (r.user || "?")), r.reason ? h("p", {}, r.reason) : null, r.file ? h("p", { class: "small" }, r.file) : null,
        isViewer() ? null : h("button", { class: "danger", onclick: () => del([r], false) }, "Delete permanently"));
    });
    boxes.push([cb, r, tr]); tb.append(tr);
  }
  const wrap = h("div", { class: "findings", tabindex: "-1", onclick: () => (state.activeSel = sel) });
  state.activeSel = sel;
  wrap.append(bar, rows.length ? h("table", { class: "qtable" }, h("thead", {}, h("tr", {}, h("th", { class: "cb" }, head), ["Severity", "Endpoint", "Category", "Indicator", "File", "Quarantined", "By"].map((c) => h("th", {}, c)))), tb)
    : h("div", { class: "empty card" }, "No detections are in quarantine. Detections quarantined in the EFD Dashboard on any endpoint appear here within seconds."));
  sync();
  return h("div", {}, h("h1", {}, "Quarantine"),
    h("p", { class: "muted" }, "Detections waiting for remediation in the EFD Dashboard quarantine of every endpoint. Deleting removes them permanently from the endpoint's drive."),
    h("div", { class: "row" }, count), wrap);
}
