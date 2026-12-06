/* qready dashboard: finding history (`qready history --json`). Values from the file are escaped before insertion. */
(function () {
  "use strict";
  const esc = (v) =>
    String(v ?? "").replace(
      /[&<>"']/g,
      (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
    );
  const PRIOS = ["P0", "P1", "P2", "P3"];
  const COLOR = { P0: "var(--p0)", P1: "var(--p1)", P2: "var(--p2)", P3: "var(--p3)" };
  const STATUS = {
    new: "var(--p1)",
    open: "var(--p2)",
    reintroduced: "var(--p0)",
    resolved: "var(--p3)",
    accepted: "var(--muted)",
  };

  function chart(timeline) {
    const W = 760;
    const H = 180;
    const pad = 28;
    const totals = timeline.map((t) => PRIOS.reduce((s, p) => s + (t.open[p] || 0), 0));
    const max = Math.max(1, ...totals);
    const bw = Math.min(46, (W - 2 * pad) / Math.max(1, timeline.length) - 10);
    const bars = timeline
      .map((t, i) => {
        const x = pad + i * ((W - 2 * pad) / Math.max(1, timeline.length)) + 5;
        let y = H - pad;
        const segs = PRIOS.map((p) => {
          const h = ((t.open[p] || 0) / max) * (H - 2 * pad);
          y -= h;
          return h
            ? `<rect x="${x}" y="${y}" width="${bw}" height="${h}" fill="${COLOR[p]}"><title>scan ${esc(t.scan)}: ${p} ${t.open[p]}</title></rect>`
            : "";
        }).join("");
        const ev = Object.entries(t.events || {})
          .filter(([k]) => !k.startsWith("set:"))
          .map(([k, v]) => `${k} ${v}`)
          .join(", ");
        return `${segs}<text x="${x + bw / 2}" y="${H - pad + 14}" text-anchor="middle">#${esc(t.scan)}</text>
          <text x="${x + bw / 2}" y="${y - 6}" text-anchor="middle" class="hv">${totals[i]}</text>
          <title>${esc(t.at)} · ${esc(ev || "no changes")}</title>`;
      })
      .join("");
    return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Open findings per recorded scan, by priority">
      <line x1="${pad}" y1="${H - pad}" x2="${W - pad}" y2="${H - pad}" stroke="rgba(110,255,236,.2)"/>${bars}</svg>`;
  }

  window.qreadyHistory = {
    accepts: (obj) => obj && obj.format === "qready-history",
    render(hist, el, label) {
      const body = el.querySelector("#h-body");
      const empty = el.querySelector("#h-empty");
      if (!hist || !hist.timeline || !hist.timeline.length) {
        body.hidden = true;
        empty.hidden = false;
        return;
      }
      body.hidden = false;
      empty.hidden = true;
      el.querySelector("#h-count").textContent =
        `${hist.timeline.length} scans, ${hist.findings.length} findings tracked`;
      el.querySelector("#h-source").textContent = label || "";
      el.querySelector("#h-chart").innerHTML = chart(hist.timeline);
      el.querySelector("#h-rows").innerHTML = hist.findings
        .map(
          (
            f,
          ) => `<tr><td class="mono">${esc(f.id)}</td><td><span class="pill" style="--c:${STATUS[f.status] || "var(--muted)"}">${esc(f.status)}</span>
            ${f.manual ? `<span class="pill" style="--c:var(--hybrid)">${esc(f.manual)}</span>` : ""}</td>
            <td><span class="prio" style="--c:${COLOR[f.priority] || "var(--p3)"}">${esc(f.priority)}</span></td>
            <td>${esc(f.asset)}</td><td class="mono">${esc(f.location)}</td>
            <td class="mono">#${esc(f.first_seen)} to #${esc(f.last_seen)}${f.times_resolved ? ` · resolved ${esc(f.times_resolved)}x` : ""}</td>
            <td>${esc(f.note)}</td></tr>`,
        )
        .join("");
    },
  };
})();
