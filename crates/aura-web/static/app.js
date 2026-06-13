// aura web UI — vanilla ES module, no build step.

const $ = (id) => document.getElementById(id);
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

let lastData = null; // last ScanResponse {report, pkgbuild}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/* ---- theme ---- */
function initTheme() {
  const saved = localStorage.getItem("aura-theme");
  if (saved) document.documentElement.dataset.theme = saved;
  $("theme").addEventListener("click", () => {
    const cur = document.documentElement.dataset.theme;
    const next = cur === "dark" ? "light" : cur === "light" ? "dark"
      : (matchMedia("(prefers-color-scheme: dark)").matches ? "light" : "dark");
    document.documentElement.dataset.theme = next;
    localStorage.setItem("aura-theme", next);
  });
}

/* ---- inputs: file picker + drag & drop ---- */
function initInputs() {
  const ta = $("pkgbuild");
  $("pick").addEventListener("click", () => $("file").click());
  $("file").addEventListener("change", (e) => {
    const f = e.target.files[0];
    if (f) readFile(f);
  });
  ["dragenter", "dragover"].forEach((ev) =>
    ta.addEventListener(ev, (e) => { e.preventDefault(); ta.classList.add("dragover"); }));
  ["dragleave", "drop"].forEach((ev) =>
    ta.addEventListener(ev, () => ta.classList.remove("dragover")));
  ta.addEventListener("drop", (e) => {
    e.preventDefault();
    const f = e.dataTransfer.files[0];
    if (f) readFile(f);
  });
  $("scan").addEventListener("click", doScan);
}

const ARCHIVE_RE = /\.(tgz|tar\.gz|tar\.zst|tar\.xz|pkg\.tar\.zst|pkg\.tar\.xz)$/i;

function readFile(file) {
  if (ARCHIVE_RE.test(file.name)) { scanArchive(file); return; }
  const r = new FileReader();
  r.onload = () => {
    $("pkgbuild").value = r.result;
    $("url").value = "";
    $("pkgname").value = "";
  };
  r.readAsText(file);
}

function scanArchive(file) {
  const r = new FileReader();
  r.onload = () => postScan("/api/scan/archive", {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream" },
    body: r.result,
  });
  r.readAsArrayBuffer(file);
}

/* ---- scanning ---- */
async function doScan() {
  const name = $("pkgname").value.trim();
  const url = $("url").value.trim();
  const pkgbuild = $("pkgbuild").value;

  let endpoint, body;
  if (name) { endpoint = "/api/scan/aur"; body = { name }; }
  else if (url) { endpoint = "/api/scan/url"; body = { url }; }
  else if (pkgbuild.trim()) { endpoint = "/api/scan"; body = { pkgbuild }; }
  else { showError("Please paste a PKGBUILD, drop a file, or enter a URL / package name."); return; }

  await postScan(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

// Shared request + render path for all scan endpoints.
async function postScan(endpoint, fetchOpts) {
  const btn = $("scan");
  btn.disabled = true; btn.textContent = "Scanning…";
  $("results").innerHTML = "";
  try {
    const resp = await fetch(endpoint, fetchOpts);
    const data = await resp.json();
    if (!resp.ok) { showError(data.error || resp.statusText); return; }
    lastData = data;
    render();
  } catch (e) {
    showError("Request failed: " + e);
  } finally {
    btn.disabled = false; btn.textContent = "Scan";
  }
}

function showError(msg) {
  $("results").innerHTML = `<div class="card"><div class="error">${esc(msg)}</div></div>`;
}

/* ---- rendering ---- */
function verdict(report) {
  const h = report.highest_severity;
  if (h === "critical" || h === "high")
    return { cls: "danger", text: "Dangerous — do not install without careful review" };
  if (h === "medium") return { cls: "warn", text: "Suspicious — review before installing" };
  return { cls: "ok", text: "Unremarkable — no significant findings" };
}

function render() {
  const { report } = lastData;
  const results = $("results");

  if (!report.findings.length) {
    results.innerHTML = `<div class="card"><div class="verdict ok">✓ No issues found in <code>${esc(report.source)}</code>.</div></div>`;
    return;
  }

  const v = verdict(report);
  const counts = SEVERITIES
    .map((s) => [s, report.findings.filter((f) => f.severity === s).length])
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${n}× ${s.toUpperCase()}`)
    .join(", ");

  results.innerHTML = `
    <div class="card">
      <div class="verdict ${v.cls}">${esc(v.text)}</div>
      <div class="meta">Source: <code>${esc(report.source)}</code> · ${report.findings.length} finding(s) · ${esc(counts)} · score ${report.score}</div>
    </div>
    <div class="toolbar">
      <label>Min severity
        <select id="minsev">
          ${["info", "low", "medium", "high", "critical"].map((s) => `<option value="${s}">${s}</option>`).join("")}
        </select>
      </label>
      <button id="copy" class="ghost" type="button">Copy report JSON</button>
    </div>
    <div class="layout">
      <div class="card source"><div class="src-head" id="srchead"></div><div class="code" id="code"></div></div>
      <div class="card"><div id="findings"></div></div>
    </div>`;

  $("minsev").addEventListener("change", renderFiltered);
  $("copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      const b = $("copy"); b.textContent = "Copied!"; setTimeout(() => (b.textContent = "Copy report JSON"), 1200);
    } catch { /* clipboard may be blocked */ }
  });

  renderFiltered();
}

function renderFiltered() {
  const { report, pkgbuild } = lastData;
  const min = RANK[$("minsev").value];
  const shown = report.findings.filter((f) => RANK[f.severity] >= min);

  // map line -> highest severity rank among shown findings
  const lineSev = new Map();
  for (const f of shown) {
    if (!f.line) continue;
    const cur = lineSev.get(f.line);
    if (cur === undefined || RANK[f.severity] > RANK[cur]) lineSev.set(f.line, f.severity);
  }

  // annotated source
  const lines = pkgbuild.split("\n");
  $("srchead").textContent = `${shown.length} of ${report.findings.length} finding(s) shown`;
  $("code").innerHTML = lines.map((text, i) => {
    const n = i + 1;
    const sev = lineSev.get(n);
    const cls = sev ? `line hit s-${sev}` : "line";
    return `<div class="${cls}" id="L${n}"><span class="ln">${n}</span><span class="lc">${esc(text) || " "}</span></div>`;
  }).join("");

  // findings list
  $("findings").innerHTML = shown.length
    ? shown.map((f) => `
        <div class="finding s-${esc(f.severity)}" data-line="${f.line || ""}">
          <div>${f.new_line ? '<span class="new">[NEW]</span>' : ""}<span class="badge s-${esc(f.severity)}">${esc(f.severity.toUpperCase())}</span> ${esc(f.message)}</div>
          <div class="meta">${esc(f.rule_id)}${f.line ? " · line " + f.line : ""}</div>
          ${f.snippet ? `<pre class="snippet">${esc(f.snippet)}</pre>` : ""}
        </div>`).join("")
    : `<div class="meta">No findings at this severity.</div>`;

  for (const el of document.querySelectorAll(".finding[data-line]")) {
    el.addEventListener("click", () => {
      const n = el.getAttribute("data-line");
      if (!n) return;
      const row = $("L" + n);
      if (row) {
        row.scrollIntoView({ behavior: "smooth", block: "center" });
        row.classList.remove("flash"); void row.offsetWidth; row.classList.add("flash");
      }
    });
  }
}

initTheme();
initInputs();
