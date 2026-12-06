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
  const STATUS = {
    "quantum-vulnerable": "vuln",
    "classically-broken": "broken",
    "quantum-safe": "safe",
    hybrid: "hybrid",
    symmetric: "safe",
  };
  const state = { findings: [], cbom: null, label: "", prio: new Set(PRIOS), source: "", q: "" };

  function prop(c, name) {
    const p = (c.properties || []).find((x) => x.name === name);
    return p ? p.value : "";
  }

  function kpis() {
    const live = state.findings.filter((f) => !f.exception);
    const count = (p) => live.filter((f) => f.priority === p).length;
    const comps = (state.cbom && state.cbom.components) || [];
    const algos = comps.filter((c) => c.cryptoProperties && c.cryptoProperties.assetType === "algorithm");
    const certs = comps.filter((c) => c.cryptoProperties && c.cryptoProperties.assetType === "certificate");
    const eps = comps.filter((c) => c.cryptoProperties && c.cryptoProperties.assetType === "protocol");
    const noPq = eps.filter((c) => prop(c, "qready:pqc-key-exchange") === "false").length;
    const vuln = algos.filter((c) =>
      ["quantum-vulnerable", "classically-broken"].includes(prop(c, "qready:status")),
    ).length;
    const cells = [
      ["P0 fix now", count("P0"), "broken"],
      ["P1 key exchange", count("P1"), "vuln"],
      ["P2 signatures", count("P2"), "amber"],
      ["P3 tracked", count("P3"), "safe"],
      ["Endpoints without PQ", `${noPq}/${eps.length}`, noPq ? "vuln" : "safe"],
      ["Vulnerable algorithms", `${vuln}/${algos.length}`, vuln ? "vuln" : "safe"],
      ["Certificates", certs.length, ""],
      ["Accepted exceptions", state.findings.length - live.length, "amber"],
    ];
    $("#kpis").innerHTML = cells
      .map(([k, v, cls]) => `<div><small>${esc(k)}</small><b class="${cls}">${esc(v)}</b></div>`)
      .join("");
  }

  function filters() {
    $("#prio-filter").innerHTML = PRIOS.map(
      (p) =>
        `<button class="btab" type="button" aria-pressed="${state.prio.has(p)}" aria-selected="${state.prio.has(p)}" data-p="${p}">${p}</button>`,
    ).join("");
    const sources = [...new Set(state.findings.map((f) => f.source))].sort();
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
    $("#findings tbody").innerHTML = rows
      .map(
        (f) => `<tr><td><span class="prio ${esc(f.priority)}">${esc(f.priority)}</span></td><td>${esc(f.source)}</td>
        <td class="loc">${esc(f.location)}</td><td>${esc(f.asset)}</td>
        <td>${esc(f.message)}${f.exception ? `<br><span class="exc">exception: ${esc(f.exception)}</span>` : ""}</td>
        <td class="loc">${esc(f.confidence || "confirmed")}</td></tr>`,
      )
      .join("");
  }

  function bySource() {
    const counts = {};
    for (const f of state.findings) counts[f.source] = (counts[f.source] || 0) + 1;
    const max = Math.max(1, ...Object.values(counts));
    $("#by-source").innerHTML = Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .map(
        ([k, v]) =>
          `<div class="bar"><span class="k">${esc(k)}</span><div class="track"><div class="fill" style="width:${(100 * v) / max}%;background:var(--teal)"></div></div><span class="v">${v}</span></div>`,
      )
      .join("");
  }

  function algorithms() {
    const comps = (state.cbom && state.cbom.components) || [];
    const algos = comps.filter((c) => c.cryptoProperties && c.cryptoProperties.assetType === "algorithm");
    $("#a-count").textContent = `${algos.length}`;
    $("#algos tbody").innerHTML = algos
      .map((c) => {
        const ap = c.cryptoProperties.algorithmProperties || {};
        const st = prop(c, "qready:status");
        const seen = ((c.evidence && c.evidence.occurrences) || []).length;
        return `<tr><td>${esc(c.name)}</td><td>${esc(ap.primitive)}</td><td><span class="pill ${STATUS[st] || "amber"}">${esc(st)}</span></td>
          <td>${esc(ap.nistQuantumSecurityLevel)}</td><td>${seen || ""}</td></tr>`;
      })
      .join("");
  }

  function chains() {
    const comps = (state.cbom && state.cbom.components) || [];
    const byRef = Object.fromEntries(comps.map((c) => [c["bom-ref"], c]));
    const deps = (state.cbom && state.cbom.dependencies) || [];
    const parent = Object.fromEntries(deps.map((d) => [d.ref, (d.dependsOn || [])[0]]));
    const certs = comps.filter((c) => c.cryptoProperties && c.cryptoProperties.assetType === "certificate");
    const issuers = new Set(Object.values(parent));
    const leaves = certs.filter((c) => !issuers.has(c["bom-ref"]) && parent[c["bom-ref"]]);
    const keyOf = (c) => {
      const kref = c.cryptoProperties.certificateProperties.subjectPublicKeyRef;
      const k = byRef[kref];
      const algo = k && byRef[k.cryptoProperties.relatedCryptoMaterialProperties.algorithmRef];
      return algo ? algo : null;
    };
    const node = (c) => {
      const cp = c.cryptoProperties.certificateProperties;
      const a = keyOf(c);
      const st = a ? prop(a, "qready:status") : "";
      return `<div class="node">${esc(c.name)} <span class="pill ${STATUS[st] || "amber"}">${esc(a ? a.name : "?")}</span>
        <small>valid until ${esc((cp.notValidAfter || "").slice(0, 10))} · ${esc(prop(c, "qready:location"))}</small></div>`;
    };
    $("#c-count").textContent = `${certs.length} certificates, ${deps.length} links`;
    if (!leaves.length) {
      $("#chains").innerHTML =
        '<p class="caveat">No issuer links in this CBOM (certificates without key identifiers, or none scanned).</p>';
      return;
    }
    $("#chains").innerHTML = leaves
      .slice(0, 30)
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
    const comps = (state.cbom && state.cbom.components) || [];
    const libs = comps.filter((c) => c.type === "library");
    $("#l-count").textContent = `${libs.length}`;
    const cls = { yes: "safe", "pq-library": "safe", conditional: "amber", no: "vuln", unknown: "amber" };
    $("#libs tbody").innerHTML = libs
      .map((c) => {
        const pq = prop(c, "qready:pq-capable");
        return `<tr><td>${esc((c.group ? c.group + "/" : "") + c.name)}</td><td>${esc(c.version || "not pinned")}</td>
          <td><span class="pill ${cls[pq] || ""}">${esc(pq)}</span></td><td class="loc">${esc(prop(c, "qready:manifest"))}</td></tr>`;
      })
      .join("");
  }

  function render() {
    $("#dataset").textContent = state.label;
    kpis();
    filters();
    findingsTable();
    bySource();
    algorithms();
    chains();
    libraries();
  }

  function accept(obj) {
    if (obj && obj.bomFormat === "CycloneDX") {
      state.cbom = obj;
      return "CBOM";
    }
    if (obj && Array.isArray(obj.findings)) {
      state.findings = obj.findings;
      return "findings";
    }
    throw new Error("not a qready findings file or a CycloneDX CBOM");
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
    state.label = `Showing your files: ${got.join("; ")}`;
    render();
  }

  document.addEventListener("click", (e) => {
    const b = e.target.closest("#prio-filter .btab");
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
  $("#files").addEventListener("change", (e) => loadFiles([...e.target.files]));
  const drop = $("#drop");
  ["dragenter", "dragover"].forEach((t) =>
    drop.addEventListener(t, (e) => {
      e.preventDefault();
      drop.classList.add("over");
    }),
  );
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, () => drop.classList.remove("over")));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    loadFiles([...e.dataTransfer.files]);
  });

  Promise.all(
    ["data/lab-findings.json", "data/lab-cbom.json"].map((u) => fetch(u, { cache: "no-store" }).then((r) => r.json())),
  )
    .then(([f, c]) => {
      accept(f);
      accept(c);
      state.label =
        "Showing: the qready lab scan (5 local TLS servers, 2 PKIs, source fixtures, a SoftHSM2 token, 7 manifests).";
      render();
    })
    .catch(() => {
      state.label = "Could not load the lab scan. Drop your own files above.";
      render();
    });
})();
