/* qready dashboard: renders a `qready scan --json` output and a CycloneDX CBOM entirely in the browser.
   Every value from a loaded file is escaped before it reaches the page. */
(function () {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const esc = (v) =>
    String(v ?? "").replace(
      /[&<>"']/g,
      (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
    );
  const PRIOS = ["P0", "P1", "P2", "P3"];
  const PRIO = {
    P0: ["var(--p0)", "Fix now", "broken or failing today"],
    P1: ["var(--p1)", "Key exchange", "harvest now, decrypt later"],
    P2: ["var(--p2)", "Signatures", "and long-lived keys"],
    P3: ["var(--p3)", "Tracked", "quantum-safe or informational"],
  };
  const STATUS = {
    "quantum-vulnerable": "var(--p1)",
    "classically-broken": "var(--p0)",
    "quantum-safe": "var(--p3)",
    hybrid: "var(--hybrid)",
    symmetric: "var(--p3)",
  };
  const PQ = {
    yes: "var(--p3)",
    "pq-library": "var(--p3)",
    conditional: "var(--p2)",
    no: "var(--p1)",
    unknown: "var(--p2)",
  };
  const LAB_LABEL = "qready lab scan: 5 local TLS servers, 2 PKIs, source fixtures, a SoftHSM2 token, 7 manifests";
  const state = { findings: [], cbom: null, graph: null, history: null, historyLabel: "", label: "", lab: null, prio: new Set(PRIOS), source: "", q: "" };

  const prop = (c, name) => ((c.properties || []).find((x) => x.name === name) || {}).value || "";
  const comps = () => (state.cbom && state.cbom.components) || [];
  const ofType = (t) => comps().filter((c) => c.cryptoProperties && c.cryptoProperties.assetType === t);
  const live = () => state.findings.filter((f) => !f.exception);

  function kpis() {
    const count = (p) => live().filter((f) => f.priority === p).length;
    const algos = ofType("algorithm");
    const eps = ofType("protocol");
    const noPq = eps.filter((c) => prop(c, "qready:pqc-key-exchange") === "false").length;
    const vuln = algos.filter((c) =>
      ["quantum-vulnerable", "classically-broken"].includes(prop(c, "qready:status")),
    ).length;
    const tile = ([k, v, c, sub]) =>
      `<div class="kpi" style="--c:${c}"><small>${esc(k)}</small><b>${esc(v)}</b><span>${esc(sub)}</span></div>`;
    $("#kpis").innerHTML = PRIOS.map((p) => tile([`${p} · ${PRIO[p][1]}`, count(p), PRIO[p][0], PRIO[p][2]])).join("");
    $("#kpis-sys").innerHTML = [
      ["Endpoints without PQ", `${noPq}/${eps.length}`, noPq ? "var(--p1)" : "var(--p3)", "TLS key exchange"],
      ["Vulnerable algorithms", `${vuln}/${algos.length}`, vuln ? "var(--p1)" : "var(--p3)", "in the CBOM"],
      ["Exceptions", state.findings.length - live().length, "var(--p2)", "accepted by policy"],
    ]
      .map(tile)
      .join("");
  }

  function mix() {
    const counts = PRIOS.map((p) => live().filter((f) => f.priority === p).length);
    const total = counts.reduce((a, b) => a + b, 0);
    $("#mix-note").textContent = total ? `${total} open findings` : "no findings";
    $("#mix").innerHTML = PRIOS.map((p, i) =>
      counts[i] ? `<div style="--c:${PRIO[p][0]};flex:${counts[i]}" title="${p}: ${counts[i]}"></div>` : "",
    ).join("");
    $("#mix-legend").innerHTML = PRIOS.map(
      (p, i) =>
        `<li><i style="--c:${PRIO[p][0]}"></i>${p} ${esc(PRIO[p][1])} <b>${counts[i]}</b>${
          total ? ` (${Math.round((100 * counts[i]) / total)}%)` : ""
        }</li>`,
    ).join("");
  }

  function filters() {
    $("#prio-filter").innerHTML = PRIOS.map(
      (p) =>
        `<button class="chip" type="button" style="--c:${PRIO[p][0]}" aria-pressed="${state.prio.has(p)}" data-p="${p}">${p}</button>`,
    ).join("");
    const sources = [...new Set(state.findings.map((f) => f.source))].sort();
    if (!sources.includes(state.source)) state.source = "";
    $("#source-filter").innerHTML =
      '<option value="">All sources</option>' +
      sources.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
    $("#source-filter").value = state.source;
  }

  function findingsTable() {
    const q = state.q.toLowerCase();
    const rows = state.findings.filter(
      (f) =>
        state.prio.has(f.priority) &&
        (!state.source || f.source === state.source) &&
        (!q || `${f.location} ${f.asset} ${f.message}`.toLowerCase().includes(q)),
    );
    $("#f-count").textContent = `${rows.length} of ${state.findings.length}`;
    $("#n-findings").textContent = state.findings.length || "";
    $("#findings-body").innerHTML = rows.length
      ? rows
          .map(
            (
              f,
            ) => `<tr><td><span class="prio" style="--c:${(PRIO[f.priority] || PRIO.P3)[0]}">${esc(f.priority)}</span></td>
        <td>${esc(f.source)}</td><td class="mono">${esc(f.location)}</td><td>${esc(f.asset)}</td>
        <td>${esc(f.message)}${f.exception ? `<span class="exc">exception: ${esc(f.exception)}</span>` : ""}</td>
        <td class="mono">${esc(f.confidence || "confirmed")}</td></tr>`,
          )
          .join("")
      : `<tr><td colspan="6" class="empty">${state.findings.length ? "No findings match these filters." : "No findings file loaded."}</td></tr>`;
  }

  function bySource() {
    const counts = {};
    for (const f of live()) counts[f.source] = (counts[f.source] || 0) + 1;
    const max = Math.max(1, ...Object.values(counts));
    const rows = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    $("#by-source").innerHTML = rows.length
      ? rows
          .map(
            ([k, v]) =>
              `<div class="bar"><span>${esc(k)}</span><div class="track"><div class="fill" style="width:${(100 * v) / max}%"></div></div><span class="v">${v}</span></div>`,
          )
          .join("")
      : '<p class="empty">No findings loaded.</p>';
  }

  function algorithms() {
    const algos = ofType("algorithm");
    $("#a-count").textContent = algos.length ? `${algos.length}` : "";
    $("#n-algos").textContent = algos.length || "";
    $("#algos-body").innerHTML = algos.length
      ? algos
          .map((c) => {
            const ap = c.cryptoProperties.algorithmProperties || {};
            const st = prop(c, "qready:status");
            const seen = ((c.evidence && c.evidence.occurrences) || []).length;
            return `<tr><td>${esc(c.name)}</td><td>${esc(ap.primitive)}</td><td><span class="pill" style="--c:${STATUS[st] || "var(--p2)"}">${esc(st || "unknown")}</span></td>
          <td>${esc(ap.nistQuantumSecurityLevel)}</td><td>${seen || ""}</td></tr>`;
          })
          .join("")
      : `<tr><td colspan="5" class="empty">No CBOM loaded.</td></tr>`;
  }

  function chains() {
    const all = comps();
    const byRef = Object.fromEntries(all.map((c) => [c["bom-ref"], c]));
    const deps = (state.cbom && state.cbom.dependencies) || [];
    const parent = Object.fromEntries(deps.map((d) => [d.ref, (d.dependsOn || [])[0]]));
    const certs = ofType("certificate");
    const issuers = new Set(Object.values(parent));
    const leaves = certs.filter((c) => !issuers.has(c["bom-ref"]) && parent[c["bom-ref"]]);
    const keyAlgo = (c) => {
      const k = byRef[((c.cryptoProperties || {}).certificateProperties || {}).subjectPublicKeyRef];
      const rel = k && k.cryptoProperties && k.cryptoProperties.relatedCryptoMaterialProperties;
      return rel ? byRef[rel.algorithmRef] : null;
    };
    const node = (c) => {
      const cp = (c.cryptoProperties || {}).certificateProperties || {};
      const a = keyAlgo(c);
      const st = a ? prop(a, "qready:status") : "";
      return `<div class="node">${esc(c.name)} <span class="pill" style="--c:${STATUS[st] || "var(--p2)"}">${esc(a ? a.name : "key ?")}</span>
        <small>valid until ${esc((cp.notValidAfter || "").slice(0, 10))} · ${esc(prop(c, "qready:location"))}</small></div>`;
    };
    $("#c-count").textContent = certs.length ? `${certs.length} certificates, ${deps.length} issuer links` : "";
    $("#n-certs").textContent = certs.length || "";
    if (!leaves.length) {
      $("#chains").innerHTML = `<p class="empty">${
        certs.length
          ? "No issuer links in this CBOM (certificates without key identifiers)."
          : "No certificates in the loaded CBOM."
      }</p>`;
      return;
    }
    $("#chains").innerHTML = leaves
      .slice(0, 40)
      .map((leaf) => {
        const path = [leaf];
        let cur = leaf;
        while (parent[cur["bom-ref"]] && byRef[parent[cur["bom-ref"]]] && path.length < 6) {
          cur = byRef[parent[cur["bom-ref"]]];
          path.push(cur);
        }
        return `<div class="chain">${path.map(node).join('<div class="arrow">↑ issued by</div>')}</div>`;
      })
      .join("");
  }

  function libraries() {
    const libs = comps().filter((c) => c.type === "library");
    $("#l-count").textContent = libs.length ? `${libs.length}` : "";
    $("#n-libs").textContent = libs.length || "";
    $("#libs-body").innerHTML = libs.length
      ? libs
          .map((c) => {
            const pq = prop(c, "qready:pq-capable");
            return `<tr><td>${esc((c.group ? c.group + "/" : "") + c.name)}</td><td class="mono">${esc(c.version || "not pinned")}</td>
          <td><span class="pill" style="--c:${PQ[pq] || "var(--muted)"}">${esc(pq || "n/a")}</span></td><td class="mono">${esc(prop(c, "qready:manifest"))}</td></tr>`;
          })
          .join("")
      : `<tr><td colspan="4" class="empty">No crypto libraries in the loaded CBOM (scan with --deps).</td></tr>`;
  }

  function render() {
    $("#dataset").textContent = state.label;
    const ts = state.cbom && state.cbom.metadata && state.cbom.metadata.timestamp;
    $("#stamp").textContent = ts ? `CBOM generated ${ts.slice(0, 16).replace("T", " ")} UTC` : "";
    $("#reset").hidden = !state.lab || state.label.startsWith("qready lab");
    kpis();
    mix();
    filters();
    findingsTable();
    bySource();
    algorithms();
    chains();
    libraries();
    if (window.qreadyGraph) window.qreadyGraph.render(state.graph, $("#graph"));
    if (window.qreadyHistory) window.qreadyHistory.render(state.history, $("#history"), state.historyLabel);
  }

  function accept(obj) {
    if (window.qreadyHistory && window.qreadyHistory.accepts(obj)) {
      state.history = obj;
      state.historyLabel = "Your history file.";
      return "history";
    }
    if (window.qreadyGraph && window.qreadyGraph.accepts(obj)) {
      state.graph = obj;
      return "graph";
    }
    if (obj && obj.bomFormat === "CycloneDX") {
      state.cbom = obj;
      return "CBOM";
    }
    if (obj && Array.isArray(obj.findings)) {
      state.findings = obj.findings;
      return "findings";
    }
    throw new Error("not a qready findings file, CycloneDX CBOM or qready graph");
  }

  async function loadFiles(files) {
    const got = [];
    for (const file of files) {
      try {
        got.push(`${accept(JSON.parse(await file.text()))} from ${file.name}`);
      } catch (e) {
        got.push(`${file.name}: ${e.message}`);
      }
    }
    if (got.length) {
      state.label = `Your files: ${got.join("; ")}`;
      render();
    }
  }

  // events
  document.addEventListener("click", (e) => {
    const b = e.target.closest("#prio-filter .chip");
    if (!b) return;
    const p = b.dataset.p;
    if (state.prio.has(p)) state.prio.delete(p);
    else state.prio.add(p);
    filters();
    findingsTable();
  });
  $("#source-filter").addEventListener("change", (e) => {
    state.source = e.target.value;
    findingsTable();
  });
  $("#search").addEventListener("input", (e) => {
    state.q = e.target.value;
    findingsTable();
  });
  $("#files").addEventListener("change", (e) => {
    loadFiles([...e.target.files]);
    e.target.value = "";
  });
  $("#reset").addEventListener("click", () => {
    if (!state.lab) return;
    state.findings = state.lab.findings;
    state.cbom = state.lab.cbom;
    state.graph = state.lab.graph;
    state.label = LAB_LABEL;
    render();
  });

  if (window.qreadyGraph) window.qreadyGraph.bind($("#graph"));
  const veil = $("#dropveil");
  let depth = 0;
  window.addEventListener("dragenter", (e) => {
    e.preventDefault();
    depth++;
    veil.classList.add("on");
  });
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("dragleave", () => {
    depth = Math.max(0, depth - 1);
    if (!depth) veil.classList.remove("on");
  });
  window.addEventListener("drop", (e) => {
    e.preventDefault();
    depth = 0;
    veil.classList.remove("on");
    loadFiles([...((e.dataTransfer && e.dataTransfer.files) || [])]);
  });

  // highlight the section in view
  const links = [...document.querySelectorAll(".nav a")];
  if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver(
      (entries) => {
        for (const en of entries) {
          if (!en.isIntersecting) continue;
          links.forEach((a) => a.classList.toggle("on", a.getAttribute("href") === `#${en.target.id}`));
        }
      },
      { rootMargin: "0px 0px -75% 0px" },
    );
    links.forEach((a) => {
      const t = document.querySelector(a.getAttribute("href"));
      if (t) io.observe(t);
    });
  }

  Promise.all(
    ["../data/lab-findings.json", "../data/lab-cbom.json", "../data/lab-graph.json"].map((u) =>
      fetch(u, { cache: "no-store" }).then((r) => r.json()),
    ),
  )
    .then(([f, c, gr]) => {
      state.lab = { findings: f.findings, cbom: c, graph: gr };
      accept(f);
      accept(c);
      accept(gr);
      state.label = LAB_LABEL;
      render();
    })
    .catch(() => {
      state.label = "Could not load the lab scan. Load your own files.";
      render();
    });
  fetch("../data/demo-history.json", { cache: "no-store" })
    .then((r) => r.json())
    .then((h) => {
      if (state.history) return; // a file the user loaded wins
      state.history = h;
      state.historyLabel =
        "Demonstration data: the two scans recorded by examples/end-to-end/demo.py (SHA-1 found, migration validated, then resolved).";
      render();
    })
    .catch(() => {});
})();
