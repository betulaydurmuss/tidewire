// tidewire panel: hash-routed pages over the JSON API, refreshed when the
// server says a capture changed.
import { tideLine, lanes, Stevens, strip, fmtDur, fmtBytes, fmtRate } from './graph.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');
const tip = $('#tip');

const state = {
  token: '',
  meta: null,
  captures: [],
  cid: sessionStorage.getItem('tidewire.capture') || '',
  view: null,
  viewKey: '',
  flowsUI: { q: '', grade: '', sort: 'score', dir: 1 },
  stevens: null,
  dirPick: {},
};

// --- small DOM helper; text is always set as text ---------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat()) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API ---------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

function current() {
  return state.captures.find((c) => c.id === state.cid) || null;
}

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  return state.view;
}

// --- almanac column -----------------------------------------------------
function renderAlmanac() {
  const pick = $('#capture-pick');
  pick.replaceChildren(...state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, c.name)));
  pick.disabled = state.captures.length === 0;
  const c = current();
  const line = $('#capture-line');
  line.replaceChildren();
  line.classList.toggle('live', !!(c && c.live));
  if (c) {
    const span = c.stats.first && c.stats.last ? (Date.parse(c.stats.last) - Date.parse(c.stats.first)) * 1e6 : 0;
    line.append(`${c.flows} connections · ${c.stats.packets.toLocaleString('en')} packets · ${fmtDur(span)}`);
    if (c.live) line.append(' · live');
    if (c.error) line.append(h('span', { class: 'red' }, ' · stopped early'));
  } else {
    line.append('No capture loaded.');
  }
}

$('#capture-pick').addEventListener('change', (e) => {
  state.cid = e.target.value;
  sessionStorage.setItem('tidewire.capture', state.cid);
  renderAlmanac();
  route();
});

function setNav(name) {
  for (const a of document.querySelectorAll('nav a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

// --- shared bits ----------------------------------------------------------
const LIMITS = {
  none: 'Nothing held it back',
  'too-short': 'Too short to tell',
  handshake: 'Handshake',
  reset: 'Reset',
  receiver: 'Receiver too slow',
  loss: 'Packet loss',
  window: 'Receive window',
  stall: 'Stalled',
  application: 'Sender in bursts',
};

function grade(g) {
  return h('span', { class: `grade ${g}`, title: `grade ${g}` }, g);
}

function ends(r) {
  return h('span', { class: 'ends' }, r.client, h('span', { class: 'arrow' }, '→'), r.server);
}

function emptyState(title, text) {
  return h('div', { class: 'empty' },
    svgWave(),
    h('p', {}, h('strong', {}, title)),
    h('p', {}, text));
}

function svgWave() {
  const ns = 'http://www.w3.org/2000/svg';
  const s = document.createElementNS(ns, 'svg');
  s.setAttribute('viewBox', '0 0 120 40');
  const p = document.createElementNS(ns, 'path');
  p.setAttribute('d', 'M2 26 C18 8, 32 8, 46 22 S74 36, 90 18 S110 10, 118 16');
  s.appendChild(p);
  return s;
}

function needCapture() {
  page.replaceChildren(
    h('h1', {}, 'No capture yet'),
    h('p', { class: 'dek' }, 'Open a pcap or pcapng file on the Captures page, start the panel with files, or run it with -demo.'),
    emptyState('Nothing to read', 'tidewire reads capture files; it never sends a packet.'),
  );
}

function showTip(html, e) {
  if (!html) { tip.hidden = true; return; }
  tip.replaceChildren(...html);
  tip.hidden = false;
  const x = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
  const y = Math.min(e.clientY + 14, window.innerHeight - tip.offsetHeight - 8);
  tip.style.left = x + 'px';
  tip.style.top = y + 'px';
}

// --- Overview -------------------------------------------------------------
async function overview() {
  setNav('overview');
  const v = await view();
  if (!v) return needCapture();
  const s = v.summary;
  const rows = [...v.rows].sort((a, b) => a.start - b.start);
  const tide = h('canvas', { 'aria-label': 'Throughput across the capture' });
  const laneHost = h('div', { class: 'lanes-host' });
  const limiters = Object.entries(s.limiters).sort((a, b) => b[1] - a[1]);
  const maxLim = Math.max(1, ...limiters.map((l) => l[1]));
  page.replaceChildren(
    h('h1', {}, v.info.name),
    h('p', { class: 'dek' }, `${v.info.format || 'capture'} · ${v.info.link || 'link unknown'} · ${s.flows} TCP connections over ${fmtDur(s.duration)}. Each line below is one connection, drawn where it sat in time.`),
    h('div', { class: 'figures' },
      fig(s.flows, 'connections'),
      fig(fmtDur(s.medianRtt), 'median handshake'),
      fig(fmtBytes(s.bytes), 'data moved'),
      fig(s.repeats, 'segments sent again', s.repeats ? 'red' : ''),
      fig(fmtDur(s.zeroWindow), 'windows closed', s.zeroWindow ? 'amber' : ''),
      fig(`${s.findings.bad} / ${s.findings.warn}`, 'bad / warn findings', s.findings.bad ? 'red' : ''),
    ),
    h('h2', {}, 'The tide', h('small', {}, 'payload across all connections')),
    tide,
    h('h2', {}, 'Connections', h('small', {}, 'click a line to open it')),
    laneHost,
    h('div', { class: 'legend' },
      h('span', {}, h('i', { class: 'l-span' }), 'connection'),
      h('span', {}, h('i', { class: 'l-rex' }), 'sent again'),
      h('span', {}, h('i', { class: 'l-zero' }), 'window closed'),
      h('span', {}, h('i', { class: 'l-stall' }), 'stalled'),
      h('span', {}, '× reset')),
    h('div', { class: 'two' },
      h('section', {},
        h('h2', {}, 'What held them back'),
        h('ul', { class: 'bars' }, limiters.map(([k, n]) =>
          h('li', {}, h('span', {}, LIMITS[k] || k),
            barEl(n / maxLim, k === 'none' || k === 'too-short' ? '' : 'warm'),
            h('span', { class: 'v' }, n))))),
      h('section', {},
        h('h2', {}, 'Worst connections'),
        s.worst.length
          ? h('ul', { class: 'worst' }, s.worst.map((r) =>
            h('li', {}, grade(r.grade),
              h('div', {}, h('a', { href: `#/flow/${r.id}` }, ends(r)),
                h('div', { class: 'what' }, r.worst || LIMITS[r.limiter])))))
          : h('p', { class: 'muted' }, 'Every connection graded A.'))),
  );
  const span = tideLine(tide, v.throughput, s.duration);
  lanes(laneHost, rows, span, (r) => { location.hash = `#/flow/${r.id}`; }, (r, e) => {
    if (!r) return showTip(null);
    showTip([
      h('div', {}, h('strong', {}, `${r.grade} · connection ${r.id}`), ` · ${LIMITS[r.limiter] || r.limiter}`),
      h('div', { class: 'ends' }, `${r.client} → ${r.server}`),
      h('div', { class: 'muted' }, `${fmtDur(r.duration)} · down ${fmtBytes(r.bytesDown)} · up ${fmtBytes(r.bytesUp)} · ${r.repeats} sent again`),
      r.worst ? h('div', {}, r.worst) : null,
    ], e);
  });
}

function fig(n, k, tone) {
  return h('div', { class: 'figure' }, h('span', { class: `n ${tone || ''}` }, n), h('span', { class: 'k' }, k));
}

function barEl(frac, tone) {
  const b = h('div', { class: `bar ${tone}` });
  const s = h('span');
  s.style.width = Math.max(2, frac * 100).toFixed(1) + '%';
  b.append(s);
  return b;
}

// --- Connections table ----------------------------------------------------
const COLS = [
  ['grade', 'grade', (r) => r.score],
  ['id', '#', (r) => r.id, 'num'],
  ['ends', 'client → server', (r) => r.client],
  ['start', 'start', (r) => r.start, 'num'],
  ['duration', 'duration', (r) => r.duration, 'num'],
  ['down', 'down', (r) => r.bytesDown, 'num'],
  ['up', 'up', (r) => r.bytesUp, 'num'],
  ['goodput', 'goodput', (r) => r.goodput, 'num'],
  ['rtt', 'handshake', (r) => r.rtt, 'num'],
  ['repeats', 'again', (r) => r.repeats, 'num'],
  ['limiter', 'held back by', (r) => r.limiter],
];

async function flows() {
  setNav('flows');
  const v = await view();
  if (!v) return needCapture();
  const ui = state.flowsUI;
  const tbody = h('tbody');
  const head = h('tr');
  const search = h('input', { type: 'search', placeholder: 'Filter by address, port, state or limiter', value: ui.q, 'aria-label': 'Filter connections' });
  const grades = h('div', { class: 'seg', role: 'group', 'aria-label': 'Grade' });
  const count = h('span', { class: 'muted' });

  const fill = () => {
    const q = ui.q.toLowerCase();
    let rows = v.rows.filter((r) => (!ui.grade || r.grade === ui.grade) &&
      (!q || `${r.client} ${r.server} ${r.state} ${r.limiter} ${r.worst}`.toLowerCase().includes(q)));
    const col = COLS.find((c) => c[0] === ui.sort) || COLS[0];
    rows = rows.sort((a, b) => (col[2](a) > col[2](b) ? 1 : col[2](a) < col[2](b) ? -1 : a.id - b.id) * ui.dir);
    count.textContent = `${rows.length} of ${v.rows.length}`;
    tbody.replaceChildren(...rows.map((r) => h('tr', { onclick: () => { location.hash = `#/flow/${r.id}`; } },
      h('td', {}, grade(r.grade)),
      h('td', { class: 'num' }, h('a', { href: `#/flow/${r.id}` }, r.id)),
      h('td', {}, ends(r), r.worst ? h('div', { class: `muted ${r.worstSeverity === 'bad' ? 'red' : ''}` }, r.worst) : null),
      h('td', { class: 'num' }, r.start ? fmtDur(r.start) : '0 s'),
      h('td', { class: 'num' }, fmtDur(r.duration)),
      h('td', { class: 'num' }, fmtBytes(r.bytesDown)),
      h('td', { class: 'num' }, fmtBytes(r.bytesUp)),
      h('td', { class: 'num' }, fmtRate(r.goodput)),
      h('td', { class: 'num' }, fmtDur(r.rtt)),
      h('td', { class: `num ${r.repeats ? 'red' : ''}` }, r.repeats),
      h('td', {}, LIMITS[r.limiter] || r.limiter))));
    head.replaceChildren(...COLS.map(([key, label, , cls]) => h('th', { class: cls || '' },
      h('button', {
        'aria-sort': ui.sort === key ? (ui.dir > 0 ? 'ascending' : 'descending') : null,
        onclick: () => { if (ui.sort === key) ui.dir = -ui.dir; else { ui.sort = key; ui.dir = 1; } fill(); },
      }, label))));
    grades.replaceChildren(...['', 'A', 'B', 'C', 'D', 'F'].map((g) => h('button', {
      'aria-pressed': ui.grade === g ? 'true' : 'false',
      onclick: () => { ui.grade = g; fill(); },
    }, g || 'all')));
  };
  search.addEventListener('input', () => { ui.q = search.value; fill(); });
  fill();
  page.replaceChildren(
    h('h1', {}, 'Connections'),
    h('p', { class: 'dek' }, 'Every TCP connection in the capture, worst first. Goodput is new data per second while data was moving; the handshake time is the full round trip seen from the capture point.'),
    h('div', { class: 'tools' }, search, grades, count),
    h('table', {}, h('thead', {}, head), tbody),
  );
}

// --- One connection -------------------------------------------------------
const KINDS = {
  'fast-retransmit': 'fast retransmit', rto: 'timeout retransmit', retransmit: 'retransmit',
  'spurious-retransmit': 'spurious retransmit', 'out-of-order': 'out of order',
  'segment-not-captured': 'not captured', 'dup-ack': 'duplicate ack', 'zero-window': 'window closed',
  'window-open': 'window opened', 'window-full': 'window full', 'window-probe': 'window probe',
  keepalive: 'keep-alive', reset: 'reset', refused: 'refused', fin: 'fin', stall: 'stall',
  syn: 'syn', 'syn-retry': 'syn again', synack: 'syn/ack', 'synack-retry': 'syn/ack again',
};

async function flowPage(id, keep) {
  setNav('flows');
  const c = current();
  if (!c) return needCapture();
  const d = await api(`/api/captures/${c.id}/flows/${id}`);
  const f = d.flow;
  const r = d.result;
  const dirs = f.dirs;
  const pickKey = `${c.id}:${id}`;
  let dir = state.dirPick[pickKey];
  if (dir == null) dir = dirs[1].unique >= dirs[0].unique ? 1 : 0;
  const names = ['client → server', 'server → client'];

  const cv = h('canvas', { 'aria-label': 'Time-sequence graph' });
  const readout = h('div', { class: 'readout', 'aria-live': 'off' });
  const flightCv = h('canvas', { 'aria-label': 'Bytes in flight' });
  const rttCv = h('canvas', { 'aria-label': 'Round-trip samples' });

  const switcher = h('div', { class: 'seg', role: 'group', 'aria-label': 'Direction' }, [0, 1].map((i) => h('button', {
    'aria-pressed': dir === i ? 'true' : 'false',
    onclick: () => { state.dirPick[pickKey] = i; flowPage(id); },
  }, `${names[i]} data · ${fmtBytes(dirs[i].unique)}`)));

  const hs = f.handshake;
  const shake = hs.sawSyn || hs.sawSynack ? h('div', { class: 'shake' },
    h('span', { class: `pkt ${hs.synRetries ? 'red' : ''}` }, hs.synRetries ? `SYN ×${hs.synRetries + 1}` : 'SYN'),
    h('span', { class: 'gap' }, hs.sawSynack ? fmtDur(hs.serverRtt) : 'no answer'),
    h('span', { class: `pkt ${f.state === 'refused' ? 'red' : ''}` }, f.state === 'refused' ? 'RST' : 'SYN/ACK'),
    hs.sawAck ? [h('span', { class: 'gap' }, hs.clientRtt ? fmtDur(hs.clientRtt) : 'at once'), h('span', { class: 'pkt' }, 'ACK')] : null,
  ) : h('p', { class: 'muted' }, 'The capture began after the handshake.');

  const facts = h('dl', { class: 'facts' },
    h('dt', { class: 'h' }, ''), h('dd', { class: 'h' }, names[0]), h('dd', { class: 'h' }, names[1]),
    ...factRows(dirs, r));

  const evKind = h('select', { 'aria-label': 'Event kind' },
    h('option', { value: '' }, 'all events'),
    ...[...new Set(f.events.map((e) => e.kind))].map((k) => h('option', { value: k }, KINDS[k] || k)));
  const evBody = h('tbody');
  const fillEvents = () => {
    const k = evKind.value;
    const list = f.events.filter((e) => !k || e.kind === k).slice(0, 1500);
    evBody.replaceChildren(...list.map((e) => h('tr', {},
      h('td', {}, fmtDur(e.at) === '–' ? '0 ms' : fmtDur(e.at)),
      h('td', {}, e.dir === 0 ? 'c → s' : 's → c'),
      h('td', { class: /retransmit|rto|reset|refused/.test(e.kind) ? 'red' : /window/.test(e.kind) ? 'amber' : '' }, KINDS[e.kind] || e.kind),
      h('td', {}, e.len ? `${fmtBytes(e.seq)} +${e.len}` : ''),
      h('td', {}, e.dur ? fmtDur(e.dur) : ''))));
  };
  evKind.addEventListener('change', fillEvents);
  fillEvents();

  page.replaceChildren(
    h('div', { class: 'flow-head' },
      h('div', {},
        h('h1', {}, `Connection ${f.id}`),
        h('div', { class: 'flow-ends' }, `${f.client} → ${f.server}`),
        h('p', { class: 'muted' }, `${f.state} · ${fmtDur(d.row.duration)} · started ${fmtDur(d.row.start) === '–' ? 'at 0' : fmtDur(d.row.start)} into the capture${f.midstream ? ' · handshake not captured' : ''}`)),
      h('div', { class: 'verdict' }, h('span', { class: `big ${r.grade}` }, r.grade), h('span', { class: 'muted' }, `${r.score} / 100`))),
    h('p', { class: 'limiter' }, h('b', {}, `${LIMITS[r.limiter] || r.limiter}. `), r.limiterNote),
    h('h2', {}, 'Sequence over time', switcher),
    cv,
    readout,
    h('div', { class: 'legend' },
      h('span', {}, h('i', { class: 'l-water' }), 'acknowledged, and room in the window above it'),
      h('span', {}, h('i', { class: 'l-rex' }), 'sent again'),
      h('span', {}, h('i', { class: 'l-zero' }), 'window closed'),
      h('span', {}, 'drag to zoom, double-click to reset')),
    h('p', { class: 'sub' }, dirs[dir].flightEstimated ? 'in flight, as the sender saw it (estimated one round trip back), and the window it was offered' : 'in flight and the window it was offered'),
    flightCv,
    h('p', { class: 'sub' }, 'round-trip samples from the capture point'),
    rttCv,
    h('div', { class: 'two' },
      h('section', {}, h('h2', {}, 'Handshake'), shake, h('h2', {}, 'Both directions'), facts),
      h('section', {}, h('h2', {}, 'Findings', h('small', {}, `${r.findings.length}`)),
        r.findings.length ? h('ul', { class: 'findings' }, r.findings.map((x) =>
          h('li', {}, h('span', { class: `sev ${x.severity}` }, x.severity),
            h('div', {}, h('div', { class: 't' }, x.title), h('div', { class: 'd' }, x.detail)))))
          : h('p', { class: 'muted' }, 'Nothing to report.'))),
    h('h2', {}, 'Events', h('small', {}, `${f.events.length}${f.droppedEvents ? ` (+${f.droppedEvents} not kept)` : ''}`)),
    h('div', { class: 'tools' }, evKind),
    h('div', { class: 'events' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'at'), h('th', {}, 'way'), h('th', {}, 'what'), h('th', {}, 'sequence'), h('th', {}, 'for'))),
      evBody)),
  );

  const series = d.series;
  const zero = [];
  for (const e of f.events) {
    if (e.dir === 1 - dir && e.kind === 'window-open') zero.push({ from: e.at - e.dur, to: e.at });
  }
  if (dirs[1 - dir].zeroWindowTime && !zero.length) {
    const z = f.events.find((e) => e.dir === 1 - dir && e.kind === 'zero-window');
    if (z) zero.push({ from: z.at, to: Date.parse(f.last) * 1e6 - Date.parse(f.first) * 1e6 });
  }
  const drawStrips = (range) => {
    strip(flightCv, range, [
      { points: series[dir].flight.map((p) => ({ at: p.at, v: p.flight })), color: 'sea' },
      { points: series[dir].flight.map((p) => ({ at: p.at, v: p.window })), color: 'muted', dashed: true },
    ], { fmt: (v) => fmtBytes(Math.round(v)), empty: 'no data in this direction' });
    strip(rttCv, range, [
      { points: series[dir].rtt.map((p) => ({ at: p.at, v: p.rtt })), color: 'ink', dots: true },
    ], { fmt: (v) => fmtDur(v) === '–' ? '0' : fmtDur(v), empty: 'no samples: the capture is next to the receiver of this data' });
  };
  const prev = keep && state.stevens ? state.stevens.range : null;
  state.stevens = new Stevens(cv, readout, drawStrips);
  state.stevens.set({
    segs: series[dir].segs,
    acks: series[1 - dir].acks,
    events: f.events.filter((e) => e.dir === dir),
    zero,
  });
  if (prev) state.stevens.setRange(prev);
  else drawStrips(state.stevens.view());
}

function factRows(dirs, r) {
  const row = (k, fn, tone) => [h('dt', {}, k), ...dirs.map((d, i) => h('dd', { class: tone ? tone(d, i) : '' }, fn(d, i)))];
  return [
    ...row('packets', (d) => d.packets.toLocaleString('en')),
    ...row('data', (d) => fmtBytes(d.unique)),
    ...row('on the wire', (d) => fmtBytes(d.bytes)),
    ...row('goodput', (d, i) => fmtRate(r.dirs[i].goodput)),
    ...row('sent again', (d, i) => `${r.dirs[i].repeats} (${(r.dirs[i].repeatRate * 100).toFixed(1)}%)`, (d, i) => (r.dirs[i].repeats ? 'red' : '')),
    ...row('mss', (d) => d.mss || '–'),
    ...row('window scale', (d) => (d.wscale >= 0 ? `×${2 ** d.wscale}` : 'off')),
    ...row('sack', (d) => (d.sack ? 'yes' : 'no')),
    ...row('largest window', (d) => fmtBytes(d.maxWindow)),
    ...row('most in flight', (d) => fmtBytes(d.maxFlight) + (d.flightEstimated ? ' est.' : '')),
    ...row('first flight', (d) => fmtBytes(d.initialWindow)),
    ...row('ramp to peak', (d) => fmtDur(d.rampTime)),
    ...row('window closed', (d) => fmtDur(d.zeroWindowTime), (d) => (d.zeroWindowTime ? 'amber' : '')),
  ];
}

// --- Findings -------------------------------------------------------------
async function findings() {
  setNav('findings');
  const c = current();
  if (!c) return needCapture();
  const list = await api(`/api/captures/${c.id}/findings`);
  const groups = new Map();
  for (const f of list) {
    const g = groups.get(f.code) || { sev: f.severity, title: f.title, items: [] };
    g.items.push(f);
    groups.set(f.code, g);
  }
  const order = { bad: 0, warn: 1, info: 2 };
  const sorted = [...groups.values()].sort((a, b) => order[a.sev] - order[b.sev] || b.items.length - a.items.length);
  page.replaceChildren(
    h('h1', {}, 'Findings'),
    h('p', { class: 'dek' }, 'Every observation across the capture, grouped by kind. Open a group to see the connections it was found on.'),
    sorted.length ? h('div', {}, sorted.map((g) => h('details', { class: 'group', open: g.sev === 'bad' },
      h('summary', {}, h('span', { class: `sev ${g.sev}` }, g.sev), h('span', {}, g.title.replace(/ from the (client|server)$/, '')), h('span', { class: 'c' }, `${g.items.length} connection${g.items.length > 1 ? 's' : ''}`)),
      h('ul', {}, g.items.map((x) => h('li', {},
        h('a', { href: `#/flow/${x.flow}` }, `${x.grade} · ${x.flow}`), ' ',
        h('span', { class: 'mono' }, `${x.client} → ${x.server}`), ' ',
        h('div', { class: 'muted' }, x.detail)))))))
      : emptyState('Calm water', 'No connection in this capture gave anything to report.'),
  );
}

// --- Captures ---------------------------------------------------------------
async function captures() {
  setNav('captures');
  const status = h('div', { class: 'status', 'aria-live': 'polite' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('p', {}, 'Drop a pcap or pcapng file here, or'),
    h('button', { type: 'button', onclick: () => input.click() }, 'choose a file'),
    input);
  const upload = async (file) => {
    if (!file) return;
    status.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file, headers: { 'Content-Type': 'application/octet-stream' } });
      state.cid = info.id;
      sessionStorage.setItem('tidewire.capture', info.id);
      status.textContent = `${info.name}: ${info.flows} connections in ${info.stats.packets.toLocaleString('en')} packets.`;
      await refreshCaptures();
    } catch (e) {
      status.replaceChildren(h('span', { class: 'red' }, e.message));
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => h('tr', { onclick: () => { state.cid = c.id; sessionStorage.setItem('tidewire.capture', c.id); renderAlmanac(); location.hash = '#/overview'; } },
    h('td', {}, c.id === state.cid ? '●' : ''),
    h('td', {}, h('strong', {}, c.name), h('div', { class: 'muted mono' }, c.source)),
    h('td', {}, `${c.format || '–'} / ${c.link || '–'}`),
    h('td', { class: 'num' }, c.stats.packets.toLocaleString('en')),
    h('td', { class: 'num' }, c.flows),
    h('td', { class: 'num' }, Object.values(c.skipped).reduce((a, b) => a + b, 0)),
    h('td', {}, c.live ? h('span', { class: 'live' }, 'live') : c.error ? h('span', { class: 'red' }, c.error) : 'read'),
    h('td', {}, h('a', { href: withToken(`/api/captures/${c.id}/report?format=markdown`), onclick: (e) => e.stopPropagation() }, 'markdown'), ' · ',
      h('a', { href: withToken(`/api/captures/${c.id}/report?format=json`), onclick: (e) => e.stopPropagation() }, 'json'))));
  page.replaceChildren(
    h('h1', {}, 'Captures'),
    h('p', { class: 'dek' }, 'Files this panel has read. Pick one to explore it; download a report to attach to a ticket.'),
    state.captures.length ? h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, ''), h('th', {}, 'name'), h('th', {}, 'format'), h('th', { class: 'num' }, 'packets'), h('th', { class: 'num' }, 'connections'), h('th', { class: 'num' }, 'not tcp'), h('th', {}, 'state'), h('th', {}, 'report'))),
      h('tbody', {}, rows)) : emptyState('No captures', 'Open one below.'),
    h('h2', {}, 'Open a capture'),
    state.meta && state.meta.uploads ? [drop, status] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.'),
  );
}

// --- About -------------------------------------------------------------------
function about() {
  setNav('about');
  const m = state.meta || {};
  const def = (t, d) => [h('dt', {}, t), h('dd', {}, d)];
  page.replaceChildren(
    h('h1', {}, 'About tidewire'),
    h('div', { class: 'prose' },
      h('p', {}, 'tidewire reads packet captures and explains how each TCP connection behaved: how long it took to open, how fast data moved, what was sent twice and why, when a receiver closed its window, and what most held the connection back. It only reads files. It never sends a packet.'),
      h('h2', {}, 'Where the capture was taken matters'),
      h('p', {}, 'Every time is as seen at the capture point. Next to a client, the server’s data is acknowledged almost at once, so round trips for it are near zero, and bytes in flight are reconstructed from acknowledgements one server round trip old. The connection page says when a figure is estimated.'),
      h('h2', {}, 'Words used'),
      h('dl', {},
        ...def('Fast retransmit', 'A segment sent again after duplicate acknowledgements said it was missing. Cheap: about one round trip.'),
        ...def('Timeout retransmit', 'A segment sent again after the sender’s timer ran out. Costly: at least 200 ms of silence, and the sending rate starts over.'),
        ...def('Spurious retransmit', 'A segment sent again although the receiver had already acknowledged it.'),
        ...def('Not captured', 'A gap in the sequence numbers: data was lost before it reached the capture point.'),
        ...def('Window closed', 'The receiver advertised no room. Its application was reading more slowly than data arrived.'),
        ...def('Window full', 'The sender had a full receive window outstanding and had to wait.'),
        ...def('Grade', 'From 100 points, 30 off for each bad finding and 12 for each warning. A from 90, B from 76, C from 60, D from 40.')),
      h('h2', {}, 'This panel'),
      h('p', { class: 'mono' }, `tidewire ${m.version || ''} · mode ${m.mode || ''} · started ${m.started ? new Date(m.started).toLocaleString('en') : ''}`)),
  );
}

// --- token prompt -------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('tidewire.token', state.token); boot(); } },
    input, h('p', {}, h('button', { class: 'btn', type: 'submit' }, 'Open')));
  page.replaceChildren(h('h1', {}, 'Token needed'), h('p', { class: 'dek' }, 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- routing and live updates ------------------------------------------------
let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  tip.hidden = true;
  const [, name, arg] = (location.hash || '#/overview').split('/');
  try {
    switch (name) {
      case 'flows': await flows(); break;
      case 'flow': await flowPage(Number(arg), keep); break;
      case 'findings': await findings(); break;
      case 'captures': await captures(); break;
      case 'about': about(); break;
      default: await overview();
    }
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else page.replaceChildren(h('h1', {}, 'Something went wrong'), h('p', { class: 'dek red' }, e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderAlmanac();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderAlmanac();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw the page at most every two seconds while a capture grows; not
  // while the user is choosing a range on the graph.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    if (state.stevens && state.stevens.drag) return;
    const name = (location.hash || '').split('/')[1];
    if (name === 'about' || name === 'captures' && document.activeElement && document.activeElement.type === 'file') return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.textContent = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.textContent = 'reconnecting…'; };
}

let resizeTimer = null;
window.addEventListener('resize', () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => route(true), 200);
});

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('tidewire.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('tidewire.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    page.replaceChildren(h('h1', {}, 'Cannot reach tidewire'), h('p', { class: 'dek red' }, e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderAlmanac();
  stream();
  route();
}

boot();
