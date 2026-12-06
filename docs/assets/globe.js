/* Hero globe: a dotted Earth with live key-exchange arcs between internet hubs.
   Teal arcs are hybrid post-quantum (ML-KEM) sessions, red arcs are classical sessions that can be
   recorded now and decrypted later. The teal share follows the measured top-100 survey (48 of 76).
   Drag to spin; hover an arc to read it. Falls back to a plain dotted sphere if map data fails to load. */
(function () {
  "use strict";
  const canvas = document.getElementById("globe");
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext("2d");
  const tip = document.getElementById("globe-tip");
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const PQ_SHARE = 48 / 76;
  const TEAL = [47, 246, 225];
  const RED = [255, 90, 95];
  const HUBS = [
    ["New York", 40.7, -74.0],
    ["Ashburn", 39.0, -77.5],
    ["San Francisco", 37.8, -122.4],
    ["Seattle", 47.6, -122.3],
    ["Dallas", 32.8, -96.8],
    ["Toronto", 43.7, -79.4],
    ["São Paulo", -23.5, -46.6],
    ["Mexico City", 19.4, -99.1],
    ["London", 51.5, -0.1],
    ["Frankfurt", 50.1, 8.7],
    ["Amsterdam", 52.4, 4.9],
    ["Paris", 48.9, 2.4],
    ["Stockholm", 59.3, 18.1],
    ["Madrid", 40.4, -3.7],
    ["Lagos", 6.5, 3.4],
    ["Johannesburg", -26.2, 28.0],
    ["Cairo", 30.0, 31.2],
    ["Dubai", 25.2, 55.3],
    ["Mumbai", 19.1, 72.9],
    ["Singapore", 1.35, 103.8],
    ["Tokyo", 35.7, 139.7],
    ["Seoul", 37.6, 127.0],
    ["Hong Kong", 22.3, 114.2],
    ["Sydney", -33.9, 151.2],
  ];
  const RAD = Math.PI / 180;

  let W = 0,
    H = 0,
    R = 0,
    cx = 0,
    cy = 0,
    dpr = 1;
  let rotLon = 40,
    rotLat = -18; // degrees
  let dots = []; // [x, y, z] unit vectors of land (or grid) points
  let arcs = [];
  let rings = [];
  let dragging = false,
    lastX = 0,
    lastY = 0,
    velocity = 0.06,
    hover = null,
    mouse = null;

  function unit(lat, lon) {
    const la = lat * RAD,
      lo = lon * RAD;
    return [Math.cos(la) * Math.sin(lo), Math.sin(la), Math.cos(la) * Math.cos(lo)];
  }

  function rotate(p) {
    const a = rotLon * RAD,
      b = rotLat * RAD;
    const x1 = p[0] * Math.cos(a) - p[2] * Math.sin(a);
    const z1 = p[0] * Math.sin(a) + p[2] * Math.cos(a);
    const y2 = p[1] * Math.cos(b) - z1 * Math.sin(b);
    const z2 = p[1] * Math.sin(b) + z1 * Math.cos(b);
    return [x1, y2, z2];
  }

  function project(p, lift) {
    const s = R * (1 + (lift || 0));
    return [cx + p[0] * s, cy - p[1] * s, p[2]];
  }

  function resize() {
    const r = canvas.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = r.width;
    H = r.height;
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    R = Math.min(W, H) * 0.39;
    cx = W / 2;
    cy = H / 2;
  }

  function gridDots() {
    const out = [];
    for (let lat = -80; lat <= 80; lat += 4) {
      const n = Math.max(6, Math.round(90 * Math.cos(lat * RAD)));
      for (let i = 0; i < n; i++) out.push(unit(lat, (i / n) * 360 - 180));
    }
    return out;
  }

  // land mask: draw the world into an equirectangular bitmap once, then sample it
  async function landDots() {
    if (!window.d3 || !window.topojson) throw new Error("map libraries missing");
    const res = await fetch("https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/land-110m.json");
    if (!res.ok) throw new Error("land data " + res.status);
    const land = window.topojson.feature(await res.json(), "land");
    const mw = 720,
      mh = 360;
    const off = document.createElement("canvas");
    off.width = mw;
    off.height = mh;
    const octx = off.getContext("2d");
    const proj = window.d3.geoEquirectangular().fitSize([mw, mh], { type: "Sphere" });
    octx.fillStyle = "#fff";
    octx.beginPath();
    window.d3.geoPath(proj, octx)(land);
    octx.fill();
    const px = octx.getImageData(0, 0, mw, mh).data;
    const out = [];
    for (let lat = -82; lat <= 84; lat += 1.6) {
      const n = Math.max(8, Math.round(225 * Math.cos(lat * RAD)));
      for (let i = 0; i < n; i++) {
        const lon = (i / n) * 360 - 180;
        const [x, y] = proj([lon, lat]);
        const k = (Math.floor(y) * mw + Math.floor(x)) * 4;
        if (px[k + 3] > 128) out.push(unit(lat, lon));
      }
    }
    return out;
  }

  function slerp(a, b, t) {
    const d = Math.acos(Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2])));
    if (d < 1e-6) return a.slice();
    const s = Math.sin(d),
      wa = Math.sin((1 - t) * d) / s,
      wb = Math.sin(t * d) / s;
    return [a[0] * wa + b[0] * wb, a[1] * wa + b[1] * wb, a[2] * wa + b[2] * wb];
  }

  function newArc() {
    let i = Math.floor(Math.random() * HUBS.length),
      j = Math.floor(Math.random() * HUBS.length);
    if (i === j) j = (j + 7) % HUBS.length;
    const pq = Math.random() < PQ_SHARE;
    const a = unit(HUBS[i][1], HUBS[i][2]),
      b = unit(HUBS[j][1], HUBS[j][2]);
    const span = Math.acos(a[0] * b[0] + a[1] * b[1] + a[2] * b[2]);
    return {
      from: HUBS[i][0],
      to: HUBS[j][0],
      a,
      b,
      pq,
      t: 0,
      speed: 0.0045 + Math.random() * 0.004,
      h: Math.min(0.22, 0.07 + span * 0.1),
      done: false,
      fade: 1,
    };
  }

  function arcPoint(arc, t) {
    const p = slerp(arc.a, arc.b, t);
    return [p, Math.sin(Math.PI * t) * arc.h];
  }

  function rgba(c, a) {
    return `rgba(${c[0]},${c[1]},${c[2]},${a})`;
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);
    // atmosphere
    const g = ctx.createRadialGradient(cx, cy, R * 0.85, cx, cy, R * 1.35);
    g.addColorStop(0, "rgba(47,246,225,0.10)");
    g.addColorStop(1, "rgba(47,246,225,0)");
    ctx.fillStyle = g;
    ctx.beginPath();
    ctx.arc(cx, cy, R * 1.35, 0, Math.PI * 2);
    ctx.fill();
    // body
    const body = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.4, R * 0.1, cx, cy, R);
    body.addColorStop(0, "rgba(20,70,68,0.95)");
    body.addColorStop(1, "rgba(3,10,11,0.98)");
    ctx.fillStyle = body;
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = "rgba(110,255,236,0.18)";
    ctx.lineWidth = 1;
    ctx.stroke();
    // land dots
    for (let i = 0; i < dots.length; i++) {
      const p = rotate(dots[i]);
      if (p[2] <= 0) continue;
      const [x, y] = project(p);
      ctx.fillStyle = rgba(TEAL, 0.18 + 0.7 * p[2]);
      ctx.fillRect(x - 0.9, y - 0.9, 1.8, 1.8);
    }
    // hubs
    for (const h of HUBS) {
      const p = rotate(unit(h[1], h[2]));
      if (p[2] <= 0) continue;
      const [x, y] = project(p);
      ctx.fillStyle = rgba([233, 243, 242], 0.5 + 0.5 * p[2]);
      ctx.beginPath();
      ctx.arc(x, y, 2.1, 0, Math.PI * 2);
      ctx.fill();
    }
    // arcs
    hover = null;
    for (const arc of arcs) {
      const col = arc.pq ? TEAL : RED;
      const head = Math.min(arc.t, 1);
      const tail = arc.done ? Math.min(1, (arc.t - 1) * 1.6) : Math.max(0, head - 0.55);
      ctx.lineWidth = arc.pq ? 1.6 : 1.8;
      if (!arc.pq) ctx.setLineDash([5, 4]);
      let prev = null;
      const steps = 40;
      for (let k = 0; k <= steps; k++) {
        const t = tail + ((head - tail) * k) / steps;
        const [p0, lift] = arcPoint(arc, t);
        const p = rotate(p0);
        const [x, y, z] = project(p, lift);
        if (prev && (z > -0.05 || prev[2] > -0.05)) {
          const a = Math.min(1, (0.25 + (k / steps)) * arc.fade * (z > 0 ? 1 : 0.22));
          ctx.strokeStyle = rgba(col, a);
          ctx.beginPath();
          ctx.moveTo(prev[0], prev[1]);
          ctx.lineTo(x, y);
          ctx.stroke();
          if (mouse && !hover && Math.hypot(mouse[0] - x, mouse[1] - y) < 7 && z > 0) hover = arc;
        }
        prev = [x, y, z];
      }
      ctx.setLineDash([]);
      if (!arc.done) {
        const [p0, lift] = arcPoint(arc, head);
        const p = rotate(p0);
        if (p[2] > 0) {
          const [x, y] = project(p, lift);
          ctx.fillStyle = rgba(col, 1);
          ctx.shadowColor = rgba(col, 0.9);
          ctx.shadowBlur = 10;
          ctx.beginPath();
          ctx.arc(x, y, 2.6, 0, Math.PI * 2);
          ctx.fill();
          ctx.shadowBlur = 0;
        }
      }
    }
    // "recorded" pulses where classical sessions land
    for (const r of rings) {
      const p = rotate(r.p);
      if (p[2] <= 0) continue;
      const [x, y] = project(p);
      ctx.strokeStyle = rgba(RED, 1 - r.t);
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.arc(x, y, 3 + r.t * 22, 0, Math.PI * 2);
      ctx.stroke();
    }
    if (tip) {
      if (hover && mouse) {
        tip.hidden = false;
        tip.style.left = mouse[0] + 14 + "px";
        tip.style.top = mouse[1] + 10 + "px";
        tip.className = "globe-tip " + (hover.pq ? "pq" : "classical");
        tip.textContent =
          `${hover.from} → ${hover.to}: ` +
          (hover.pq ? "hybrid ML-KEM, safe to record" : "classical ECDH, recordable today");
      } else tip.hidden = true;
    }
  }

  function step() {
    if (!dragging) rotLon += velocity;
    for (const arc of arcs) {
      arc.t += arc.speed;
      if (!arc.done && arc.t >= 1) {
        arc.done = true;
        if (!arc.pq) rings.push({ p: arc.b, t: 0 });
      }
      if (arc.done) arc.fade = Math.max(0, 1 - (arc.t - 1) * 1.6);
    }
    arcs = arcs.filter((a) => a.fade > 0);
    while (arcs.length < 20) arcs.push(newArc());
    for (const r of rings) r.t += 0.02;
    rings = rings.filter((r) => r.t < 1);
  }

  function loop() {
    step();
    draw();
    requestAnimationFrame(loop);
  }

  function pos(e) {
    const r = canvas.getBoundingClientRect();
    return [e.clientX - r.left, e.clientY - r.top];
  }
  canvas.addEventListener("pointerdown", (e) => {
    dragging = true;
    [lastX, lastY] = pos(e);
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", (e) => {
    mouse = pos(e);
    if (!dragging) return;
    const [x, y] = mouse;
    rotLon += (x - lastX) * 0.35;
    rotLat = Math.max(-60, Math.min(60, rotLat + (y - lastY) * 0.25));
    velocity = Math.max(-0.6, Math.min(0.6, (x - lastX) * 0.05)) || 0.06;
    lastX = x;
    lastY = y;
    if (reduce) draw();
  });
  const end = () => {
    dragging = false;
    if (Math.abs(velocity) < 0.04) velocity = 0.06;
  };
  canvas.addEventListener("pointerup", end);
  canvas.addEventListener("pointercancel", end);
  canvas.addEventListener("pointerleave", () => {
    mouse = null;
    if (reduce) draw();
  });
  window.addEventListener("resize", () => {
    resize();
    if (reduce) draw();
  });

  resize();
  dots = gridDots();
  for (let i = 0; i < 20; i++) {
    const a = newArc();
    a.t = Math.random();
    arcs.push(a);
  }
  landDots()
    .then((d) => {
      dots = d;
      if (reduce) draw();
    })
    .catch(() => {
      /* keep the plain dotted sphere */
    });
  if (reduce) {
    velocity = 0;
    draw();
  } else requestAnimationFrame(loop);
})();
