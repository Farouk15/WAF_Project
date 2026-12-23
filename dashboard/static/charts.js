/* Minimal SVG / HTML chart helpers - no external libraries (works offline, CSP-safe).
   All text is set with textContent, never innerHTML. */
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";

  function svgEl(tag, attrs, text) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function niceMax(v) {
    if (v <= 0) return 1;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
    return 10 * p;
  }
  function fmt(v) {
    if (v >= 1000) return (v / 1000).toFixed(v >= 10000 ? 0 : 1) + "k";
    return Number.isInteger(v) ? String(v) : v.toFixed(v < 10 ? 1 : 0);
  }
  function hhmmss(epoch) {
    const d = new Date(epoch * 1000);
    return d.toTimeString().slice(0, 8);
  }

  const PAD = { l: 40, r: 10, t: 10, b: 24 };

  function axes(svg, W, H, max, unit) {
    for (let i = 0; i <= 4; i++) {
      const y = PAD.t + (H - PAD.t - PAD.b) * (1 - i / 4);
      svg.appendChild(svgEl("line", { x1: PAD.l, x2: W - PAD.r, y1: y, y2: y, class: "grid-line" }));
      svg.appendChild(svgEl("text", { x: PAD.l - 6, y: y + 4, "text-anchor": "end" }, fmt(max * i / 4) + (i === 4 && unit ? unit : "")));
    }
  }

  /* Stacked bars: buckets = [{t, allowed, blocked, other}] */
  function stackedBars(svg, buckets, keys, colors) {
    clear(svg);
    const W = 640, H = 220;
    const max = niceMax(Math.max(1, ...buckets.map(b => keys.reduce((s, k) => s + (b[k] || 0), 0))));
    axes(svg, W, H, max);
    const n = buckets.length, plotW = W - PAD.l - PAD.r, plotH = H - PAD.t - PAD.b;
    const bw = plotW / Math.max(n, 1);
    buckets.forEach((b, i) => {
      let y = H - PAD.b;
      const x = PAD.l + i * bw + bw * 0.12;
      keys.forEach((k, ki) => {
        const v = b[k] || 0;
        if (!v) return;
        const h = plotH * v / max;
        y -= h;
        const r = svgEl("rect", { x: x, y: y, width: Math.max(bw * 0.76, 1), height: h, fill: colors[ki], rx: 1.5 });
        r.appendChild(svgEl("title", {}, hhmmss(b.t) + "  " + k + ": " + v));
        svg.appendChild(r);
      });
      if (i % 12 === 0 && x < W - 40) svg.appendChild(svgEl("text", { x: x, y: H - 6 }, hhmmss(b.t).slice(0, 5)));
    });
  }

  /* Line chart: series = [{values:[..], color}] ; x = index */
  function lines(svg, series, unit, emptyText) {
    clear(svg);
    const W = 640, H = 220;
    const all = series.flatMap(s => s.values);
    if (!all.length) {
      svg.appendChild(svgEl("text", { x: W / 2, y: H / 2, "text-anchor": "middle" }, emptyText || "No data yet"));
      return;
    }
    const max = niceMax(Math.max(...all));
    axes(svg, W, H, max, unit);
    const plotW = W - PAD.l - PAD.r, plotH = H - PAD.t - PAD.b;
    series.forEach(s => {
      const n = s.values.length;
      if (!n) return;
      const pts = s.values.map((v, i) => {
        const x = PAD.l + (n === 1 ? plotW / 2 : plotW * i / (n - 1));
        const y = PAD.t + plotH * (1 - v / max);
        return x.toFixed(1) + "," + y.toFixed(1);
      });
      svg.appendChild(svgEl("polyline", { points: pts.join(" "), fill: "none", stroke: s.color, "stroke-width": 1.6, "stroke-linejoin": "round" }));
    });
    svg.appendChild(svgEl("text", { x: PAD.l, y: H - 6 }, "older"));
    svg.appendChild(svgEl("text", { x: W - PAD.r, y: H - 6, "text-anchor": "end" }, "newest"));
  }

  /* Horizontal bars (HTML): items = [{label, value, color, title}] */
  function hbars(container, items, suffix) {
    clear(container);
    const max = Math.max(1, ...items.map(i => i.value));
    items.forEach(it => {
      const row = document.createElement("div"); row.className = "hbar";
      const lab = document.createElement("div"); lab.textContent = it.label; if (it.title) lab.title = it.title;
      const track = document.createElement("div"); track.className = "track";
      const fill = document.createElement("div"); fill.className = "fill";
      fill.style.width = (100 * it.value / max) + "%"; fill.style.background = it.color;
      track.appendChild(fill);
      const v = document.createElement("div"); v.className = "v"; v.textContent = fmt(it.value) + (suffix || "");
      row.append(lab, track, v);
      container.appendChild(row);
    });
  }

  window.Charts = { stackedBars, lines, hbars, clear, fmt, hhmmss };
})();
