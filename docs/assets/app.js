"use strict";

const $ = (s) => document.querySelector(s);
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );

const STATUS = {
  "quantum-vulnerable": { cls: "vuln", label: "quantum-vulnerable" },
  "classically-broken": { cls: "broken", label: "broken today" },
  "quantum-safe": { cls: "safe", label: "post-quantum" },
  hybrid: { cls: "hybrid", label: "hybrid PQ" },
  symmetric: { cls: "safe", label: "fine (symmetric)" },
  "non-security": { cls: "amber", label: "non-security use" },
  unknown: { cls: "amber", label: "unknown" },
};

/* ---------- 1. the visitor's own browser ---------- */
async function browserCheck() {
  const big = $("#bv-big"),
    kex = $("#bv-kex");
  try {
    const ctrl = new AbortController();
    setTimeout(() => ctrl.abort(), 8000);
    const r = await fetch("https://pq.cloudflareresearch.com/cdn-cgi/trace", {
      cache: "no-store",
      signal: ctrl.signal,
    });
    const kv = Object.fromEntries(
      (await r.text())
        .trim()
        .split("\n")
        .map((l) => l.split("=")),
    );
    const k = kv.kex || "unknown";
    const pq = /MLKEM|Kyber/i.test(k);
    big.innerHTML = pq
      ? '<span class="safe">Post-quantum protected.</span>'
      : '<span class="vuln">Not post-quantum yet.</span>';
    kex.textContent = `key exchange: ${k} · ${kv.tls || ""}`;
    if (!pq) {
      $("#bv-note").textContent =
        "Your browser used a classical key exchange. Current Chrome, Edge and Firefox support X25519MLKEM768; updating usually fixes this. (Checked against pq.cloudflareresearch.com.)";
    }
  } catch {
    big.innerHTML = '<span class="amber">Couldn\'t check.</span>';
    kex.textContent = "an extension or network blocked pq.cloudflareresearch.com";
  }
}

/* ---------- 2. deadline clocks ---------- */
function clocks() {
  const tick = () => {
    const now = Date.now();
    for (const [id, iso] of [
      ["#c2027", "2027-03-15T00:00:00Z"],
      ["#c2030", "2031-01-01T00:00:00Z"],
      ["#c2035", "2036-01-01T00:00:00Z"],
    ]) {
      let s = Math.max(0, Math.floor((Date.parse(iso) - now) / 1000));
      const d = Math.floor(s / 86400);
      s -= d * 86400;
      const h = Math.floor(s / 3600);
      s -= h * 3600;
      const m = Math.floor(s / 60);
      s -= m * 60;
      $(id).innerHTML =
        `${d.toLocaleString()}<span>days</span>${String(h).padStart(2, "0")}<span>h</span>${String(m).padStart(2, "0")}<span>m</span>${String(s).padStart(2, "0")}<span>s</span>`;
    }
  };
  tick();
  setInterval(tick, 1000);
}

/* ---------- 3. live demo (real qready under Pyodide) ---------- */
let py = null;
let mode = "cert";
let lastCbom = null;
const SAMPLES = {
  cert: [
    ["Typical website certificate (ECDSA + RSA chain)", "samples/cert-classic.pem"],
    ["Post-quantum certificate (ML-DSA-65)", "samples/cert-pqc.pem"],
    ["Legacy certificate (RSA-1024, SHA-1)", "samples/cert-legacy.pem"],
    ["Chain to a P-256 CA (Chrome, March 2027)", "samples/cert-p256-chain.pem"],
  ],
  code: [
    ["Python app", "samples/code-python.py", "python"],
    ["Go service", "samples/code-go.go", "go"],
    ["Java service", "samples/code-java.java", "java"],
    ["TypeScript app", "samples/code-js.ts", "js"],
  ],
};

async function loadEngine() {
  const status = $("#status");
  try {
    py = await loadPyodide();
    await py.loadPackage("cryptography");
    const files = await (await fetch("py/manifest.json", { cache: "no-store" })).json();
    py.FS.mkdirTree("/qready_site/qready");
    for (const [f, v] of Object.entries(files)) {
      const r = await fetch(`py/qready/${f}?v=${encodeURIComponent(v)}`);
      if (!r.ok) throw new Error(`py/qready/${f}: HTTP ${r.status}`);
      py.FS.writeFile(`/qready_site/qready/${f}`, await r.text());
    }
    py.runPython("import sys; sys.path.insert(0, '/qready_site'); import qready.webdemo as wd");
    status.textContent = "Engine ready. Real qready, running locally.";
  } catch (e) {
    status.textContent = "Could not load the engine (" + e + "). Try reloading.";
  }
}

function renderSamples() {
  const box = $("#samples");
  box.innerHTML = "";
  for (const [label, path, lang] of SAMPLES[mode]) {
    const b = document.createElement("button");
    b.className = "chip";
    b.textContent = label;
    b.onclick = async () => {
      $("#input").value = await (await fetch(path)).text();
      if (lang) $("#lang").value = lang;
      run();
    };
    box.appendChild(b);
  }
  $("#hint").textContent =
    mode === "cert"
      ? "Paste a PEM certificate (or drop a .pem/.crt file here)."
      : "Paste source code. qready lists every cryptographic call it recognises.";
  $("#lang").hidden = mode !== "code";
  $("#input").placeholder = mode === "cert" ? "-----BEGIN CERTIFICATE-----" : "import hashlib\nhashlib.md5(data)";
}

function badge(status) {
  const s = STATUS[status] || STATUS.unknown;
  return `<span class="badge ${s.cls}">${esc(s.label)}</span>`;
}

function findingsList(findings) {
  if (!findings.length) return "";
  return `<div class="findings"><strong>Migration plan</strong><ul>${findings
    .slice(0, 12)
    .map(
      (f) =>
        `<li><span class="prio ${esc(f.priority)}">${esc(f.priority)}</span>${esc(f.message)}${f.transition ? ` <span class="mono" style="color:var(--muted)">· ${esc(f.transition)}</span>` : ""}</li>`,
    )
    .join("")}</ul></div>`;
}

function render(res) {
  const out = $("#out");
  if (res.error) {
    out.innerHTML = `<div class="result"><p class="vuln">${esc(res.error)}</p></div>`;
    return;
  }
  lastCbom = res.cbom;
  let html = "";
  if (res.certificates) {
    html = res.certificates
      .map(
        (
          c,
        ) => `<div class="result"><div class="head"><span class="alg">${esc(c.key)}${c.ca ? " · CA" : ""}</span>${badge(c.status)}</div>
        <p>${esc(c.plain)}</p>
        <div class="meta">${esc(c.subject)} · signed with ${esc(c.signature)} · expires ${esc(c.not_after)} (${esc(c.days_left)} days)<br>${esc(c.transition)}</div></div>`,
      )
      .join("");
  } else {
    html = res.usages.length
      ? res.usages
          .map(
            (
              u,
            ) => `<div class="result"><div class="head"><span class="alg">line ${esc(u.line)} · ${esc(u.algorithm)}</span>${badge(u.status)}</div>
        <p>${esc(u.plain)}</p><div class="meta">${esc(u.api)}<br>confidence: ${esc(u.confidence)}${u.note ? " · " + esc(u.note) : ""}</div></div>`,
          )
          .join("")
      : '<div class="result"><p>No cryptographic calls recognised. (qready matches known APIs; algorithms chosen through variables are not visible to it.)</p></div>';
  }
  html += findingsList(res.findings);
  html += '<div class="row"><button class="btn" id="dl">Download CycloneDX CBOM</button></div>';
  out.innerHTML = html;
  $("#dl").onclick = () => {
    const blob = new Blob([JSON.stringify(lastCbom, null, 2)], { type: "application/json" });
    const a = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(blob),
      download: "qready-cbom.json",
    });
    a.click();
    URL.revokeObjectURL(a.href);
  };
}

function run() {
  if (!py) {
    $("#status").textContent = "Still loading the engine, one moment…";
    return;
  }
  const text = $("#input").value;
  py.globals.set("_text", text);
  py.globals.set("_lang", $("#lang").value);
  const call =
    mode === "cert" ? "wd.to_json(wd.analyze_certificates(_text))" : "wd.to_json(wd.analyze_code(_text, _lang))";
  try {
    render(JSON.parse(py.runPython(call)));
  } catch (e) {
    render({ error: "Analysis failed: " + String(e).split("\n").slice(-2).join(" ") });
  }
}

function demo() {
  document.querySelectorAll(".btab").forEach((t) =>
    t.addEventListener("click", () => {
      document.querySelectorAll(".btab").forEach((x) => x.setAttribute("aria-selected", String(x === t)));
      mode = t.dataset.mode;
      $("#input").value = "";
      $("#out").innerHTML = '<div class="empty">Pick a sample or paste your own.</div>';
      renderSamples();
    }),
  );
  $("#run").onclick = run;
  const ta = $("#input");
  ta.addEventListener("dragover", (e) => e.preventDefault());
  ta.addEventListener("drop", async (e) => {
    e.preventDefault();
    const f = e.dataTransfer.files[0];
    if (f && f.size < 2_000_000) {
      ta.value = await f.text();
      run();
    }
  });
  renderSamples();
  loadEngine();
}

/* ---------- 4. measured results ---------- */
function bars(el, rows, total, color) {
  el.innerHTML = rows
    .map(
      ([k, v, c]) =>
        `<div class="bar"><span class="k">${esc(k)}</span><div class="track"><div class="fill" data-w="${(100 * v) / total}" style="background:${c || color}"></div></div><span class="v">${v}</span></div>`,
    )
    .join("");
}

async function results() {
  try {
    const [survey, ct, oss] = await Promise.all(
      ["survey", "ct", "oss"].map((n) => fetch(`data/${n}.json`).then((r) => r.json())),
    );
    const reach = survey.sites.filter((s) => s.reachable);
    const pq = reach.filter((s) => s.pqc_supported);
    $("#s-pq").textContent = pq.length;
    $("#s-reach").textContent = reach.length;
    $("#s-certs").textContent = reach.length;
    $("#s-when").textContent = survey.started.slice(0, 10);
    const count = (arr, key) =>
      Object.entries(arr.reduce((m, s) => ((m[s[key]] = (m[s[key]] || 0) + 1), m), {})).sort((a, b) => b[1] - a[1]);
    bars(
      $("#bars-kex"),
      count(reach, "default_group").map(([k, v]) => [k, v, /MLKEM/.test(k) ? "var(--hybrid)" : "var(--vuln)"]),
      reach.length,
    );
    bars($("#bars-leaf"), count(reach, "leaf_key"), reach.length, "var(--vuln)");
    const ctTotal = ct.entries;
    const rsa2048 = (ct.leaf_keys.find(([k]) => k === "RSA-2048") || [0, 0])[1];
    const vuln = (ct.key_status.find(([k]) => k === "quantum-vulnerable") || [0, 0])[1];
    $("#ct-v").textContent = vuln.toLocaleString();
    $("#ct-n").textContent = ctTotal.toLocaleString();
    $("#ct-rsa").textContent = Math.round((100 * rsa2048) / ctTotal) + "%";
    const sites = oss.reduce((a, p) => a + p.call_sites, 0);
    $("#oss-sites").textContent = sites;
    $("#oss-proj").textContent = oss.length;
    $("#oss-pq").textContent = oss.reduce((a, p) => a + p.post_quantum, 0);
    const top = oss
      .filter((p) => p.call_sites)
      .sort((a, b) => b.call_sites - a.call_sites)
      .slice(0, 9);
    bars(
      $("#bars-oss"),
      top.map((p) => [p.repo.split("/")[1], p.call_sites]),
      Math.max(...top.map((p) => p.call_sites)),
      "var(--amber)",
    );
    $("#site-table tbody").innerHTML = survey.sites
      .map((s) =>
        s.reachable
          ? `<tr><td>${s.rank}</td><td>${esc(s.host)}</td><td class="${s.pqc_supported ? "hybrid" : "vuln"}">${esc(s.default_group)}</td><td>${esc(s.protocol)}</td><td>${esc(s.leaf_key)}</td></tr>`
          : `<tr><td>${s.rank}</td><td>${esc(s.domain)}</td><td colspan="3" style="color:var(--muted)">no HTTPS on domain or www (infrastructure)</td></tr>`,
      )
      .join("");
    const io = new IntersectionObserver((es) =>
      es.forEach(
        (e) =>
          e.isIntersecting && e.target.querySelectorAll(".fill").forEach((f) => (f.style.width = f.dataset.w + "%")),
      ),
    );
    document.querySelectorAll(".charts").forEach((el) => io.observe(el));
    hud(reach, ct);
  } catch (e) {
    $("#site-table tbody").innerHTML = `<tr><td colspan="5">Live data could not load (${esc(e)}); the figures above are the measured values from 2026-12-06.</td></tr>`;
  }
}

/* ---------- hero HUD (real data) ---------- */
function hud(reach, ct) {
  const groups = Object.entries(reach.reduce((m, s) => ((m[s.default_group] = (m[s.default_group] || 0) + 1), m), {})).sort((a, b) => b[1] - a[1]);
  const max = Math.max(...groups.map((g) => g[1]));
  const box = $("#hud-kex");
  box.innerHTML = groups
    .map(([g, n]) => `<div class="${/MLKEM/.test(g) ? "" : "v"}" data-h="${(100 * n) / max}" title="${esc(g)}: ${n}"><span>${esc(g.replace("X25519MLKEM768", "ML-KEM").replace("prime256v1", "P-256").replace("secp521r1", "P-521"))}</span></div>`)
    .join("");
  requestAnimationFrame(() => box.querySelectorAll("div").forEach((d) => (d.style.height = d.dataset.h + "%")));
  const total = ct.entries;
  const rsa = ct.leaf_keys.filter(([k]) => k.startsWith("RSA")).reduce((a, [, n]) => a + n, 0);
  const ec = ct.leaf_keys.filter(([k]) => k.startsWith("ECDSA")).reduce((a, [, n]) => a + n, 0);
  const r = Math.round((100 * rsa) / total);
  const e = Math.round((100 * ec) / total);
  $("#heat").innerHTML = Array.from({ length: 100 }, (_, i) => `<i class="${i < r ? "rsa" : i < r + e ? "ec" : ""}"></i>`).join("");
}

/* ---------- scroll reveals ---------- */
function reveals() {
  const io = new IntersectionObserver((es) => es.forEach((e) => e.isIntersecting && e.target.classList.add("in")), {
    threshold: 0.08,
  });
  document.querySelectorAll(".reveal").forEach((el) => io.observe(el));
}

browserCheck();
clocks();
demo();
results();
reveals();
