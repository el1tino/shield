/**
 * Tiny dependency-free SVG charts. Colours come from CSS variables so they
 * follow the light/dark theme automatically.
 */
const NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs = {}, children = []) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  for (const c of children) n.append(c);
  return n;
}
function textEl(x, y, str, attrs = {}) {
  const t = svgEl('text', { x, y, fill: 'var(--ls-text-3)', 'font-size': 11, 'font-family': 'var(--ls-font)', ...attrs });
  t.textContent = str;
  return t;
}

/** Legend entry built from DOM nodes (no innerHTML, keeps AMO's linter happy). */
function legendItem(color, label, value) {
  const item = document.createElement('span');
  const swatch = document.createElement('i');
  swatch.style.background = color;
  item.append(swatch, label);
  if (value !== undefined) {
    const b = document.createElement('b');
    b.textContent = ` ${value}`;
    item.append(b);
  }
  return item;
}

/** Round a max up to a "nice" axis: steps of 1/2/5 x 10^n, integer-only. */
export function niceScale(maxValue, targetTicks = 4) {
  const raw = Math.max(1, maxValue) / targetTicks;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw));
  return { step, max: Math.ceil(Math.max(1, maxValue) / step) * step };
}

/**
 * Multi-series line chart.
 * @param {HTMLElement} container
 * @param {{labels:string[], series:Array<{name:string,color:string,values:number[]}>}} data
 */
export function lineChart(container, data) {
  container.replaceChildren();
  const W = Math.max(320, container.clientWidth || 600), H = 260;
  const pad = { l: 36, r: 20, t: 12, b: 28 };
  const iw = W - pad.l - pad.r, ih = H - pad.t - pad.b;
  const { step: tickStep, max } = niceScale(Math.max(...data.series.flatMap((s) => s.values)));
  const n = data.labels.length;
  const x = (i) => pad.l + (n <= 1 ? iw / 2 : (i / (n - 1)) * iw);
  const y = (v) => pad.t + ih - (v / max) * ih;

  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', height: H, role: 'img', 'aria-label': 'Trend of scans and flags over time' });
  for (let v = 0; v <= max; v += tickStep) {
    svg.append(svgEl('line', { x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v), stroke: 'var(--ls-grid)', 'stroke-width': 1, 'stroke-dasharray': v === 0 ? '' : '3 4' }));
    svg.append(textEl(pad.l - 8, y(v) + 4, v.toLocaleString(), { 'text-anchor': 'end' }));
  }
  const step = Math.ceil(n / 7);
  data.labels.forEach((lab, i) => { if (i % step === 0 || i === n - 1) svg.append(textEl(x(i), H - 8, lab, { 'text-anchor': 'middle' })); });

  for (const s of data.series) {
    const pts = s.values.map((v, i) => `${x(i)},${y(v)}`);
    const area = svgEl('path', { d: `M${x(0)},${y(0)} L` + pts.join(' L') + ` L${x(n - 1)},${y(0)} Z`, fill: s.color, opacity: 0.1 });
    svg.append(area);
    const path = svgEl('path', { d: 'M' + pts.join(' L'), fill: 'none', stroke: s.color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' });
    svg.append(path);
    // Markers only on days with activity: 30 dots along the baseline are noise.
    s.values.forEach((v, i) => {
      if (!v) return;
      const c = svgEl('circle', { cx: x(i), cy: y(v), r: 3.5, fill: 'var(--ls-surface)', stroke: s.color, 'stroke-width': 2 });
      c.append(svgEl('title', {}, [document.createTextNode(`${data.labels[i]}: ${v} ${s.name}`)]));
      svg.append(c);
    });
  }
  container.append(svg);
  const legend = document.createElement('div');
  legend.className = 'legend';
  for (const s of data.series) legend.append(legendItem(s.color, s.name));
  container.append(legend);
}

/** Shorten a label that does not fit; the full text stays available on hover. */
function fitText(node, width) {
  const full = node.textContent;
  for (let n = full.length - 1; n > 0 && node.getComputedTextLength() > width; n--) node.textContent = full.slice(0, n).trimEnd() + '…';
  if (node.textContent !== full) node.append(svgEl('title', {}, [document.createTextNode(full)]));
}

/** Horizontal bar chart: [{label, value, color}] */
export function barChart(container, items, { maxBars = 10 } = {}) {
  container.replaceChildren();
  const rows = items.slice(0, maxBars);
  if (!rows.length) { container.append(Object.assign(document.createElement('p'), { className: 'muted', textContent: 'No data yet.' })); return; }
  const W = Math.max(320, container.clientWidth || 600), rowH = 26;
  const H = rows.length * rowH + 8;
  const max = Math.max(1, ...rows.map((r) => r.value));
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', height: H, role: 'img', 'aria-label': 'Breakdown' });
  container.append(svg); // text can only be measured once it is in the page
  const labels = rows.map((r, i) => {
    const t = textEl(0, i * rowH + 20, r.label, { 'text-anchor': 'end', fill: 'var(--ls-text-2)' });
    svg.append(t);
    return t;
  });
  const longest = Math.max(...labels.map((t) => t.getComputedTextLength()));
  const labelW = Math.min(W * 0.58, Math.max(Math.min(240, W * 0.42), longest + 12));
  for (const t of labels) {
    t.setAttribute('x', labelW - 8);
    fitText(t, labelW - 10);
  }
  rows.forEach((r, i) => {
    const y = i * rowH + 4;
    const w = ((W - labelW - 50) * r.value) / max;
    svg.append(svgEl('rect', { x: labelW, y: y + 4, width: W - labelW - 50, height: rowH - 10, rx: 4, fill: 'var(--ls-surface-2)' }));
    const rect = svgEl('rect', { x: labelW, y: y + 4, width: Math.max(3, w), height: rowH - 10, rx: 4, fill: r.color || 'var(--ls-chart-1)' });
    rect.append(svgEl('title', {}, [document.createTextNode(`${r.label}: ${r.value}`)]));
    svg.append(rect);
    svg.append(textEl(W - 42, y + 16, String(r.value), { fill: 'var(--ls-text)', 'font-weight': 700 }));
  });
}

/** Stacked single bar (risk breakdown). segments: [{label, value, color}] */
export function stackedBar(container, segments) {
  container.replaceChildren();
  const total = segments.reduce((s, x) => s + x.value, 0);
  const bar = document.createElement('div');
  bar.className = 'stacked';
  const legend = document.createElement('div');
  legend.className = 'legend';
  for (const s of segments) {
    if (total) {
      const seg = document.createElement('span');
      seg.style.width = `${(s.value / total) * 100}%`;
      seg.style.background = s.color;
      seg.title = `${s.label}: ${s.value}`;
      bar.append(seg);
    }
    legend.append(legendItem(s.color, s.label, s.value));
  }
  if (!total) bar.classList.add('empty');
  container.append(bar, legend);
}
