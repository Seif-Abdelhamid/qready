/* qready dashboard: dependency-graph view for a `qready scan --graph` file.
   Same traversal rules as qready/graph.py; every value from the file is escaped before it reaches the page. */
(function () {
  "use strict";
  const esc = (v) =>
    String(v ?? "").replace(
      /[&<>"']/g,
      (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
    );
  const DEPENDS = new Set([
    "contains", "performs", "calls", "uses", "provided-by", "imports", "declares",
    "has-key", "issued-by", "presents", "negotiates", "is",
  ]); // prettier-ignore
  const RANK = { library: 0, certificate: 1, "hsm-key": 2, operation: 3, endpoint: 4 };
  const COLOR = {
    operation: "#ffc463", algorithm: "#2ff6e1", library: "#7ad7ff", certificate: "#c7a6ff", endpoint: "#ff5a5f",
    function: "#e9f3f2", file: "#8aa3a1", task: "#ff2e63", "hsm-key": "#9ffbf2", manifest: "#8aa3a1", repository: "#8aa3a1",
  }; // prettier-ignore
  let G = null;
  let selected = null;
  let confirmedOnly = false;
  let root = null;

  function index(graph) {
    const nodes = Object.fromEntries(graph.nodes.map((n) => [n.id, n]));
    const out = {};
    const inn = {};
    for (const e of graph.edges) {
      if (!DEPENDS.has(e.type)) continue;
      (out[e.source] ||= []).push(e);
      (inn[e.target] ||= []).push(e);
    }
    return { graph, nodes, out, inn };
  }

  function walk(start, forward) {
    const adj = forward ? G.out : G.inn;
    const reached = new Map();
    const q = [[start, "confirmed", 0]];
    while (q.length) {
      const [cur, conf, depth] = q.shift();
      for (const e of adj[cur] || []) {
        if (confirmedOnly && e.confidence !== "confirmed") continue;
        const nxt = forward ? e.target : e.source;
        const c = conf === "inferred" || e.confidence === "inferred" ? "inferred" : "confirmed";
        if (nxt !== start && !reached.has(nxt)) {
          reached.set(nxt, { depth: depth + 1, confidence: c, via: e.type, evidence: e.evidence, method: e.method });
          q.push([nxt, c, depth + 1]);
        }
      }
    }
    return reached;
  }

  function blockers(id, uses) {
    return [...uses.keys(), id]
      .map((i) => G.nodes[i])
      .filter((n) => n && n.type === "library" && ["no", "unknown", "conditional"].includes((n.props || {}).pq));
  }

  function order() {
    const rows = [];
    for (const e of G.graph.edges) {
      if (e.type !== "affects") continue;
      const t = G.nodes[e.source];
      const target = G.nodes[e.target];
      if (!t || !target) continue;
      let depth = 0;
      if (target.type === "certificate")
        depth = [...walk(target.id, true).values()].filter((x) => x.via === "issued-by").length;
      const blocked = target.type === "operation" ? blockers(target.id, walk(target.id, true)).map((b) => b.label) : [];
      rows.push({ t, target, blocked, key: [RANK[target.type] ?? 5, depth, (t.props || {}).priority || "P9"] });
    }
    rows.sort((a, b) => a.key[0] - b.key[0] || a.key[1] - b.key[1] || String(a.key[2]).localeCompare(String(b.key[2])));
    return rows;
  }

  const badge = (n) => `<span class="pill" style="--c:${COLOR[n.type] || "var(--muted)"}">${esc(n.type)}</span>`;

  function list(reached) {
    if (!reached.size) return '<p class="empty">Nothing.</p>';
    return (
      '<ul class="glist">' +
      [...reached.entries()]
        .sort((a, b) => a[1].depth - b[1].depth)
        .slice(0, 80)
        .map(([id, r]) => {
          const n = G.nodes[id];
          return `<li style="--d:${r.depth - 1}"><button type="button" class="gnode" data-id="${esc(id)}">${badge(n)} ${esc(n.label)}</button>
            <small class="${r.confidence}">${esc(r.via)} · ${esc(r.confidence)} · ${esc(r.method)} · ${esc(r.evidence)}</small></li>`;
        })
        .join("") +
      "</ul>"
    );
  }

  function svg(id, uses, affected) {
    const W = 760;
    const left = [...affected.entries()].filter(([, r]) => r.depth === 1).slice(0, 10);
    const right = [...uses.entries()].filter(([, r]) => r.depth === 1).slice(0, 10);
    const H = Math.max(140, 34 * Math.max(left.length, right.length) + 40);
    const cx = W / 2;
    const cy = H / 2;
    const col = (items, x) =>
      items.map(([nid, r], i) => {
        const y = 30 + i * ((H - 60) / Math.max(1, items.length - 1 || 1));
        const yy = items.length === 1 ? cy : y;
        const n = G.nodes[nid];
        const label = n.label.length > 34 ? n.label.slice(0, 33) + "…" : n.label;
        const dash = r.confidence === "inferred" ? ' stroke-dasharray="4 4"' : "";
        const anchor = x < cx ? "end" : "start";
        const tx = x < cx ? x - 10 : x + 10;
        return `<g class="gsvg" data-id="${esc(nid)}" tabindex="0">
          <line x1="${cx}" y1="${cy}" x2="${x}" y2="${yy}" stroke="rgba(110,255,236,.35)"${dash}/>
          <text x="${cx + (x - cx) * 0.66}" y="${cy + (yy - cy) * 0.66 - 4}" class="elabel">${esc(r.via)}</text>
          <circle cx="${x}" cy="${yy}" r="6" fill="${COLOR[n.type] || "#8aa3a1"}"/>
          <text x="${tx}" y="${yy + 4}" text-anchor="${anchor}">${esc(label)}</text></g>`;
      });
    const me = G.nodes[id];
    return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Direct dependants and dependencies of ${esc(me.label)}">
      <text x="12" y="16" class="ehead">affected by a change</text><text x="${W - 12}" y="16" text-anchor="end" class="ehead">depends on</text>
      ${col(left, 190).join("")}${col(right, W - 190).join("")}
      <circle cx="${cx}" cy="${cy}" r="10" fill="${COLOR[me.type] || "#2ff6e1"}"/>
      <text x="${cx}" y="${cy + 26}" text-anchor="middle" class="center">${esc(me.label.length > 46 ? me.label.slice(0, 45) + "…" : me.label)}</text></svg>`;
  }

  function show() {
    if (!G || !selected) return;
    const uses = walk(selected, true);
    const affected = walk(selected, false);
    const n = G.nodes[selected];
    const gaps = (G.graph.unresolved || []).filter(
      (u) => u.node === selected || affected.has(u.node) || uses.has(u.node),
    );
    const tasks = G.graph.edges.filter(
      (e) => e.type === "affects" && (e.target === selected || affected.has(e.target)),
    );
    const bl = blockers(selected, uses);
    root.querySelector("#g-title").innerHTML = `${badge(n)} ${esc(n.label)} <code>${esc(n.id)}</code>`;
    root.querySelector("#g-svg").innerHTML = svg(selected, uses, affected);
    root.querySelector("#g-uses").innerHTML = list(uses);
    root.querySelector("#g-affected").innerHTML = list(affected);
    root.querySelector("#g-meta").innerHTML =
      `<p><b>${affected.size}</b> dependants · <b>${uses.size}</b> dependencies · <b>${tasks.length}</b> findings in scope</p>` +
      (bl.length
        ? `<p class="blk">Migration blockers: ${bl.map((b) => `${esc(b.label)} (pq: ${esc(b.props.pq)})`).join(", ")}</p>`
        : "") +
      (gaps.length
        ? `<details><summary>${gaps.length} unresolved relationship(s), not guessed</summary><ul>${gaps
            .map((u) => `<li>${esc(u.relation)} of <code>${esc(u.node)}</code>: ${esc(u.reason)}</li>`)
            .join("")}</ul></details>`
        : "");
  }

  function pick(id) {
    if (!G.nodes[id]) return;
    selected = id;
    root.querySelector("#g-pick").value = id;
    show();
  }

  function renderOrder() {
    const rows = order();
    root.querySelector("#g-order").innerHTML = rows.length
      ? "<ol>" +
        rows
          .slice(0, 60)
          .map(
            (r) => `<li><button type="button" class="gnode" data-id="${esc(r.target.id)}">${esc(r.t.label)}</button>
              <small>${esc(r.target.type)}${r.blocked.length ? " · blocked by " + esc(r.blocked.join(", ")) : ""}</small></li>`,
          )
          .join("") +
        "</ol>"
      : '<p class="empty">No findings attached to graph nodes.</p>';
  }

  window.qreadyGraph = {
    accepts: (obj) => obj && obj.format === "qready-graph",
    render(graph, el) {
      root = el;
      if (!graph) {
        el.querySelector("#g-body").hidden = true;
        el.querySelector("#g-empty").hidden = false;
        return;
      }
      el.querySelector("#g-body").hidden = false;
      el.querySelector("#g-empty").hidden = true;
      G = index(graph);
      const counts = graph.counts || {};
      el.querySelector("#g-count").textContent =
        `${counts.nodes ?? graph.nodes.length} nodes, ${counts.edges ?? graph.edges.length} edges, ${(graph.unresolved || []).length} unresolved`;
      const opts = graph.nodes
        .filter((n) => n.type !== "task")
        .sort((a, b) => a.type.localeCompare(b.type) || a.label.localeCompare(b.label))
        .map((n) => `<option value="${esc(n.id)}">${esc(n.type)}: ${esc(n.label)}</option>`);
      el.querySelector("#g-pick").innerHTML = opts.join("");
      // start on the node whose change reaches the most others
      let best = null;
      let most = -1;
      for (const n of graph.nodes) {
        if (!["certificate", "operation", "library", "algorithm"].includes(n.type)) continue;
        const k = walk(n.id, false).size;
        if (k > most) [best, most] = [n.id, k];
      }
      renderOrder();
      pick(selected && G.nodes[selected] ? selected : best || graph.nodes[0].id);
    },
    bind(el) {
      el.addEventListener("click", (e) => {
        const b = e.target.closest("[data-id]");
        if (b && G) pick(b.dataset.id);
      });
      el.querySelector("#g-pick").addEventListener("change", (e) => pick(e.target.value));
      el.querySelector("#g-confirmed").addEventListener("change", (e) => {
        confirmedOnly = e.target.checked;
        show();
      });
    },
  };
})();
