// Drawing for the panel: the tide line of a capture's throughput, the lanes
// of its connections, and the time-sequence graph of one connection with
// its flight and round-trip strips. Canvas for dense data, SVG for lanes
// that take clicks.

const NS = 'http://www.w3.org/2000/svg';
export const PAD = { left: 72, right: 16 };

export function palette() {
  const s = getComputedStyle(document.documentElement);
  const v = (n) => s.getPropertyValue(n).trim();
  return {
    ink: v('--ink'), muted: v('--muted'), rule: v('--rule'), faint: v('--faint'),
    sea: v('--sea'), water: v('--water'), red: v('--red'), amber: v('--amber'), bg: v('--bg'),
  };
}

function canvas2d(cv, height) {
  const dpr = window.devicePixelRatio || 1;
  const w = Math.max(cv.clientWidth, 200);
  cv.width = Math.round(w * dpr);
  cv.height = Math.round(height * dpr);
  cv.style.height = height + 'px';
  const ctx = cv.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, height);
  return { ctx, w, h: height };
}

// Units ---------------------------------------------------------------

export function fmtDur(ns) {
  if (!ns) return '–';
  const ms = ns / 1e6;
  if (ms >= 60000) return `${Math.floor(ms / 60000)}m${String(Math.floor((ms % 60000) / 1000)).padStart(2, '0')}s`;
  if (ms >= 10000) return `${(ms / 1000).toFixed(0)} s`;
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)} s`;
  if (ms >= 10) return `${ms.toFixed(0)} ms`;
  return `${ms.toFixed(1)} ms`;
}

export function fmtBytes(n) {
  if (n >= 1 << 30) return `${(n / (1 << 30)).toFixed(1)} GiB`;
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MiB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KiB`;
  return `${n} B`;
}

export function fmtRate(bps) {
  if (!bps) return '–';
  if (bps >= 1e9) return `${(bps / 1e9).toFixed(1)} Gbit/s`;
  if (bps >= 1e6) return `${(bps / 1e6).toFixed(1)} Mbit/s`;
  if (bps >= 1e3) return `${(bps / 1e3).toFixed(0)} kbit/s`;
  return `${bps.toFixed(0)} bit/s`;
}

// niceTicks returns round tick values covering [lo, hi].
function niceTicks(lo, hi, n) {
  const span = hi - lo;
  if (span <= 0) return [lo];
  const raw = span / n;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw) || raw;
  const out = [];
  for (let v = Math.ceil(lo / step) * step; v <= hi + step * 1e-9; v += step) out.push(v);
  return out;
}

function timeLabel(ns, span) {
  const s = ns / 1e9;
  if (span >= 120e9) return `${Math.floor(s / 60)}:${String(Math.round(s % 60)).padStart(2, '0')}`;
  if (span >= 5e9) return `${s.toFixed(0)} s`;
  if (span >= 1e9) return `${s.toFixed(1)} s`;
  return `${(ns / 1e6).toFixed(0)} ms`;
}

function timeAxis(ctx, x0, x1, y, from, to, c) {
  ctx.fillStyle = c.muted;
  ctx.strokeStyle = c.rule;
  ctx.font = '11px ui-monospace, "Cascadia Mono", Consolas, monospace';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';
  const span = to - from;
  for (const t of niceTicks(from, to, Math.max(2, Math.floor((x1 - x0) / 110)))) {
    const x = x0 + ((t - from) / span) * (x1 - x0);
    ctx.beginPath();
    ctx.moveTo(x + 0.5, y);
    ctx.lineTo(x + 0.5, y + 4);
    ctx.stroke();
    ctx.fillText(timeLabel(t, span), x, y + 6);
  }
}

// Tide line -----------------------------------------------------------

// tideLine draws throughput across the capture as a filled line.
export function tideLine(cv, tp, duration) {
  const { ctx, w, h } = canvas2d(cv, 120);
  const c = palette();
  const x0 = PAD.left;
  const x1 = w - PAD.right;
  const top = 10;
  const base = h - 24;
  const buckets = tp.buckets || [];
  const width = tp.width || 1;
  const span = Math.max(duration, buckets.length * width, 1);
  const rates = buckets.map((b) => (b * 8) / (width / 1e9));
  const peak = Math.max(...rates, 1);
  const ticks = niceTicks(0, peak, 3);
  const top0 = ticks[ticks.length - 1] || peak;
  const y = (v) => base - (v / top0) * (base - top);
  ctx.font = '11px ui-monospace, "Cascadia Mono", Consolas, monospace';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (const t of ticks) {
    ctx.strokeStyle = c.faint;
    ctx.beginPath();
    ctx.moveTo(x0, Math.round(y(t)) + 0.5);
    ctx.lineTo(x1, Math.round(y(t)) + 0.5);
    ctx.stroke();
    ctx.fillStyle = c.muted;
    ctx.fillText(t ? fmtRate(t).replace('bit/s', 'b/s') : '0', x0 - 8, y(t));
  }
  if (rates.length) {
    const px = (i) => x0 + ((i * width + width / 2) / span) * (x1 - x0);
    ctx.beginPath();
    ctx.moveTo(px(0), base);
    rates.forEach((r, i) => ctx.lineTo(px(i), y(r)));
    ctx.lineTo(px(rates.length - 1), base);
    ctx.closePath();
    ctx.fillStyle = c.water;
    ctx.fill();
    ctx.beginPath();
    rates.forEach((r, i) => (i ? ctx.lineTo(px(i), y(r)) : ctx.moveTo(px(i), y(r))));
    ctx.strokeStyle = c.sea;
    ctx.lineWidth = 1.5;
    ctx.stroke();
    ctx.lineWidth = 1;
  }
  ctx.strokeStyle = c.rule;
  ctx.beginPath();
  ctx.moveTo(x0, base + 0.5);
  ctx.lineTo(x1, base + 0.5);
  ctx.stroke();
  timeAxis(ctx, x0, x1, base, 0, span, c);
  return span;
}

// Lanes ---------------------------------------------------------------

function svg(tag, attrs) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  return el;
}

// lanes draws one line per connection on the capture's time axis, with
// its retransmissions, closed windows, stalls and resets marked on it.
export function lanes(host, rows, span, onPick, onHover) {
  host.replaceChildren();
  const w = Math.max(host.clientWidth, 300);
  const laneH = 14;
  const h = rows.length * laneH + 8;
  const x0 = PAD.left;
  const x1 = w - PAD.right;
  const x = (ns) => x0 + (ns / span) * (x1 - x0);
  const root = svg('svg', { width: w, height: h, viewBox: `0 0 ${w} ${h}`, class: 'lanes', role: 'list' });
  rows.forEach((r, i) => {
    const y = 6 + i * laneH + laneH / 2;
    const g = svg('g', { class: `lane grade-${r.grade}`, role: 'listitem', tabindex: '0' });
    g.appendChild(svg('rect', { class: 'hit', x: 0, y: y - laneH / 2, width: w, height: laneH }));
    const label = svg('text', { class: 'lane-id', x: x0 - 8, y: y + 4, 'text-anchor': 'end' });
    label.textContent = `${r.grade} ${r.id}`;
    g.appendChild(label);
    const sx = x(r.start);
    const ex = Math.max(x(r.start + r.duration), sx + 2);
    const weight = Math.min(5, 1 + Math.log10(1 + (r.bytesUp + r.bytesDown) / 4096));
    g.appendChild(svg('line', { class: 'span', x1: sx, x2: ex, y1: y, y2: y, 'stroke-width': weight.toFixed(1) }));
    for (const m of r.marks) {
      const mx = x(m.at);
      if (m.kind === 'zero-window' || m.kind === 'stall') {
        g.appendChild(svg('rect', { class: `mark ${m.kind}`, x: mx, y: y - 5, width: Math.max(x(m.at + m.dur) - mx, 2), height: 10 }));
      } else if (m.kind === 'reset') {
        g.appendChild(svg('path', { class: 'mark reset', d: `M${mx - 4},${y - 4} L${mx + 4},${y + 4} M${mx - 4},${y + 4} L${mx + 4},${y - 4}` }));
      } else {
        const tall = m.kind === 'rto' ? 6 : 4;
        g.appendChild(svg('line', { class: `mark ${m.kind}`, x1: mx, x2: mx, y1: y - tall, y2: y + tall }));
      }
    }
    g.addEventListener('click', () => onPick(r));
    g.addEventListener('keydown', (e) => { if (e.key === 'Enter') onPick(r); });
    g.addEventListener('mouseenter', (e) => onHover(r, e));
    g.addEventListener('mousemove', (e) => onHover(r, e));
    g.addEventListener('mouseleave', () => onHover(null));
    root.appendChild(g);
  });
  host.appendChild(root);
}

// Time-sequence graph -------------------------------------------------

const REPEATS = new Set(['retransmit', 'fast-retransmit', 'rto', 'spurious-retransmit']);

// Stevens draws the time-sequence graph of one direction: data segments as
// short strokes, acknowledgements as a step line, and above it the water
// up to the edge of the receive window. Drag to zoom, double-click to reset.
export class Stevens {
  constructor(cv, readout, onRange) {
    this.cv = cv;
    this.readout = readout;
    this.onRange = onRange;
    this.range = null;
    this.drag = null;
    cv.addEventListener('mousedown', (e) => { this.drag = { from: this.timeAt(e), to: null }; });
    cv.addEventListener('mousemove', (e) => this.hover(e));
    cv.addEventListener('mouseleave', () => { this.readout.textContent = ''; this.drag = null; this.draw(); });
    window.addEventListener('mouseup', (e) => this.release(e));
    cv.addEventListener('dblclick', () => this.setRange(null));
  }

  set(data) {
    this.data = data;
    const ends = [];
    for (const s of data.segs) ends.push(s.at);
    for (const a of data.acks) ends.push(a.at);
    this.full = [0, Math.max(...ends, 1)];
    this.range = null;
    this.draw();
  }

  setRange(r) {
    this.range = r;
    this.draw();
    this.onRange(this.view());
  }

  view() { return this.range || this.full; }

  timeAt(e) {
    const rect = this.cv.getBoundingClientRect();
    const [a, b] = this.view();
    const frac = (e.clientX - rect.left - PAD.left) / (rect.width - PAD.left - PAD.right);
    return a + Math.min(Math.max(frac, 0), 1) * (b - a);
  }

  hover(e) {
    if (!this.data) return;
    const t = this.timeAt(e);
    if (this.drag) {
      this.drag.to = t;
      this.draw();
      return;
    }
    const seg = nearest(this.data.segs, t);
    const ack = nearest(this.data.acks, t);
    let s = `${fmtDur(t) === '–' ? '0 ms' : fmtDur(t)}`;
    if (seg) s += `   data ${fmtBytes(seg.seq)}`;
    if (ack) s += `   acknowledged ${fmtBytes(ack.ack)}   window ${fmtBytes(ack.win - ack.ack)}`;
    this.readout.textContent = s;
  }

  release() {
    const d = this.drag;
    this.drag = null;
    if (!d || d.to == null) return;
    const [a, b] = [Math.min(d.from, d.to), Math.max(d.from, d.to)];
    const [va, vb] = this.view();
    if (b - a > (vb - va) / 200) this.setRange([a, b]);
    else this.draw();
  }

  draw() {
    if (!this.data) return;
    const { ctx, w, h } = canvas2d(this.cv, 360);
    const c = palette();
    const { segs, acks, events, zero } = this.data;
    const [t0, t1] = this.view();
    const x0 = PAD.left;
    const x1 = w - PAD.right;
    const top = 12;
    const base = h - 24;
    const inT = (t) => t >= t0 && t <= t1;
    let lo = Infinity;
    let hi = -Infinity;
    for (const s of segs) if (inT(s.at)) { lo = Math.min(lo, s.seq); hi = Math.max(hi, s.seq + s.len); }
    for (const a of acks) if (inT(a.at)) { lo = Math.min(lo, a.ack); hi = Math.max(hi, a.ack); }
    // The window edge may run far above the data; show some of it and let
    // the water run off the top rather than flatten the data.
    let edge = -Infinity;
    for (const a of acks) if (inT(a.at)) edge = Math.max(edge, a.win);
    if (!isFinite(lo)) { lo = 0; hi = 1; }
    if (isFinite(edge)) hi = Math.max(hi, Math.min(edge, hi + (hi - lo) * 0.6));
    if (hi - lo < 1) hi = lo + 1;
    const pad = (hi - lo) * 0.04;
    lo = Math.max(0, lo - pad);
    hi += pad;
    const X = (t) => x0 + ((t - t0) / (t1 - t0)) * (x1 - x0);
    const Y = (s) => base - ((s - lo) / (hi - lo)) * (base - top);

    ctx.font = '11px ui-monospace, "Cascadia Mono", Consolas, monospace';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';
    for (const v of niceTicks(lo, hi, 5)) {
      ctx.strokeStyle = c.faint;
      ctx.beginPath();
      ctx.moveTo(x0, Math.round(Y(v)) + 0.5);
      ctx.lineTo(x1, Math.round(Y(v)) + 0.5);
      ctx.stroke();
      ctx.fillStyle = c.muted;
      ctx.fillText(fmtBytes(Math.round(v)), x0 - 8, Y(v));
    }
    ctx.save();
    ctx.beginPath();
    ctx.rect(x0, top - 2, x1 - x0, base - top + 4);
    ctx.clip();

    // Closed windows: amber bands across the height.
    ctx.fillStyle = c.amber;
    ctx.globalAlpha = 0.16;
    for (const z of zero) ctx.fillRect(X(z.from), top, Math.max(X(z.to) - X(z.from), 2), base - top);
    ctx.globalAlpha = 1;

    // Water: from the acknowledgement line up to the window edge.
    const vis = acks.filter((a, i) => inT(a.at) || (acks[i + 1] && inT(acks[i + 1].at)));
    if (vis.length) {
      ctx.beginPath();
      vis.forEach((a, i) => {
        const nx = i + 1 < vis.length ? X(vis[i + 1].at) : X(t1);
        if (i === 0) ctx.moveTo(X(a.at), Y(a.win));
        ctx.lineTo(X(a.at), Y(a.win));
        ctx.lineTo(nx, Y(a.win));
      });
      for (let i = vis.length - 1; i >= 0; i--) {
        const a = vis[i];
        const nx = i + 1 < vis.length ? X(vis[i + 1].at) : X(t1);
        ctx.lineTo(nx, Y(a.ack));
        ctx.lineTo(X(a.at), Y(a.ack));
      }
      ctx.closePath();
      ctx.fillStyle = c.water;
      ctx.fill();
      // Window edge, thin; acknowledgement line, firm.
      for (const [key, color, width] of [['win', c.sea, 0.75], ['ack', c.sea, 1.6]]) {
        ctx.beginPath();
        vis.forEach((a, i) => {
          const nx = i + 1 < vis.length ? X(vis[i + 1].at) : X(t1);
          if (i === 0) ctx.moveTo(X(a.at), Y(a[key]));
          else ctx.lineTo(X(a.at), Y(a[key]));
          ctx.lineTo(nx, Y(a[key]));
        });
        ctx.strokeStyle = color;
        ctx.lineWidth = width;
        ctx.stroke();
      }
    }

    // Data segments.
    ctx.strokeStyle = c.ink;
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (const s of segs) {
      if (!inT(s.at)) continue;
      const x = Math.round(X(s.at)) + 0.5;
      const y0 = Y(s.seq);
      const y1 = Math.min(Y(s.seq + s.len), y0 - 1.5);
      ctx.moveTo(x - 1.5, y0);
      ctx.lineTo(x + 1.5, y0);
      ctx.moveTo(x, y0);
      ctx.lineTo(x, y1);
    }
    ctx.stroke();

    // Repeats in red, gaps the capture never saw as dashed grey.
    ctx.lineWidth = 2;
    for (const e of events) {
      if (!inT(e.at)) continue;
      const x = X(e.at);
      if (REPEATS.has(e.kind)) {
        ctx.strokeStyle = c.red;
        ctx.beginPath();
        ctx.moveTo(x, Y(e.seq));
        ctx.lineTo(x, Math.min(Y(e.seq + e.len), Y(e.seq) - 3));
        ctx.stroke();
        if (e.kind === 'rto') {
          ctx.beginPath();
          ctx.arc(x, Y(e.seq) + 6, 2.5, 0, Math.PI * 2);
          ctx.fillStyle = c.red;
          ctx.fill();
        }
      } else if (e.kind === 'segment-not-captured') {
        ctx.strokeStyle = c.muted;
        ctx.setLineDash([2, 2]);
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(x - 4, Y(e.seq));
        ctx.lineTo(x - 4, Y(e.seq + e.len));
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.lineWidth = 2;
      }
    }
    ctx.lineWidth = 1;

    if (this.drag && this.drag.to != null) {
      ctx.fillStyle = c.sea;
      ctx.globalAlpha = 0.12;
      ctx.fillRect(X(Math.min(this.drag.from, this.drag.to)), top, Math.abs(X(this.drag.to) - X(this.drag.from)), base - top);
      ctx.globalAlpha = 1;
    }
    ctx.restore();
    ctx.strokeStyle = c.rule;
    ctx.beginPath();
    ctx.moveTo(x0, base + 0.5);
    ctx.lineTo(x1, base + 0.5);
    ctx.stroke();
    timeAxis(ctx, x0, x1, base, t0, t1, c);
  }
}

function nearest(pts, t) {
  let lo = 0;
  let hi = pts.length - 1;
  if (hi < 0) return null;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (pts[mid].at < t) lo = mid + 1;
    else hi = mid;
  }
  if (lo > 0 && Math.abs(pts[lo - 1].at - t) < Math.abs(pts[lo].at - t)) lo--;
  return pts[lo];
}

// strip draws a small chart under the time-sequence graph on the same time
// range: lines of {at, value} with an optional dashed second series.
export function strip(cv, range, series, opts) {
  const { ctx, w, h } = canvas2d(cv, 110);
  const c = palette();
  const [t0, t1] = range;
  const x0 = PAD.left;
  const x1 = w - PAD.right;
  const top = 8;
  const base = h - 20;
  let hi = 0;
  for (const s of series) if (!s.dashed) for (const p of s.points) if (p.at >= t0 && p.at <= t1) hi = Math.max(hi, p.v);
  // A dashed ceiling far above the line is shown only up to half again.
  let ceil = 0;
  for (const s of series) if (s.dashed) for (const p of s.points) if (p.at >= t0 && p.at <= t1) ceil = Math.max(ceil, p.v);
  hi = hi ? Math.max(hi, Math.min(ceil, hi * 1.5)) : ceil;
  if (!hi) hi = 1;
  const ticks = niceTicks(0, hi, 2);
  const top0 = Math.max(ticks[ticks.length - 1], hi);
  const X = (t) => x0 + ((t - t0) / (t1 - t0)) * (x1 - x0);
  const Y = (v) => base - (v / top0) * (base - top);
  ctx.font = '11px ui-monospace, "Cascadia Mono", Consolas, monospace';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (const t of ticks) {
    ctx.strokeStyle = c.faint;
    ctx.beginPath();
    ctx.moveTo(x0, Math.round(Y(t)) + 0.5);
    ctx.lineTo(x1, Math.round(Y(t)) + 0.5);
    ctx.stroke();
    ctx.fillStyle = c.muted;
    ctx.fillText(opts.fmt(t), x0 - 8, Y(t));
  }
  ctx.save();
  ctx.beginPath();
  ctx.rect(x0, top - 2, x1 - x0, base - top + 4);
  ctx.clip();
  for (const s of series) {
    const pts = s.points.filter((p) => p.at >= t0 && p.at <= t1);
    ctx.strokeStyle = c[s.color] || c.ink;
    ctx.fillStyle = c[s.color] || c.ink;
    ctx.setLineDash(s.dashed ? [4, 3] : []);
    if (s.dots) {
      for (const p of pts) {
        ctx.beginPath();
        ctx.arc(X(p.at), Y(p.v), 1.8, 0, Math.PI * 2);
        ctx.fill();
      }
      continue;
    }
    ctx.beginPath();
    pts.forEach((p, i) => (i ? ctx.lineTo(X(p.at), Y(p.v)) : ctx.moveTo(X(p.at), Y(p.v))));
    ctx.lineWidth = s.dashed ? 1 : 1.4;
    ctx.stroke();
  }
  ctx.setLineDash([]);
  ctx.lineWidth = 1;
  ctx.restore();
  ctx.strokeStyle = c.rule;
  ctx.beginPath();
  ctx.moveTo(x0, base + 0.5);
  ctx.lineTo(x1, base + 0.5);
  ctx.stroke();
  if (!series.some((s) => s.points.length)) {
    ctx.fillStyle = c.muted;
    ctx.textAlign = 'center';
    ctx.fillText(opts.empty || 'no samples', (x0 + x1) / 2, (top + base) / 2);
  }
}
