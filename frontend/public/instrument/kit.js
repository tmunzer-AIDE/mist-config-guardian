/* kit.js: the behaviour every Instrument app shares. No dependencies, no build step.
   Load it once per page, after instrument.css. It exposes one global, Kit.
   Markup builders return HTML strings; everything they interpolate is escaped unless a
   parameter is documented as "html". Build screens from these builders and the classes in
   instrument.css instead of writing new components. */
(function () {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const root = document.documentElement;
  const app = () => root.dataset.app || 'app';
  const store = {
    get(k) { try { return localStorage.getItem(app() + '-' + k); } catch (e) { return null; } },
    set(k, v) { try { localStorage.setItem(app() + '-' + k, v); } catch (e) { /* storage may be unavailable */ } },
  };

  /* ---------- Formatting. A missing value is always an em dash, never 0 or "N/A". ---------- */
  const MISSING = '—';
  const okDate = (d) => d != null && d !== '' && !Number.isNaN(new Date(d).getTime());
  const fmt = {
    missing: MISSING,
    int: (v) => v == null ? MISSING : Math.round(v).toLocaleString('en-US'),
    num: (v, digits = 1) => v == null ? MISSING : Number(v).toFixed(digits),
    num1: (v) => v == null ? MISSING : Number(v).toFixed(1),
    num2: (v) => v == null ? MISSING : Number(v).toFixed(2),
    whole: (v) => v == null ? MISSING : String(Math.floor(v)),
    left: (seconds) => seconds == null ? MISSING : seconds < 90 ? Math.max(1, Math.round(seconds)) + ' s left' : seconds < 5400 ? Math.round(seconds / 60) + ' min left' : (seconds / 3600).toFixed(1) + ' h left',
    pct: (part, whole, digits = 1) => whole ? (100 * part / whole).toFixed(digits) + '%' : MISSING,
    big: (v) => v == null ? MISSING : v >= 1e9 ? (v / 1e9).toFixed(2) + ' B' : v >= 1e6 ? (v / 1e6).toFixed(2) + ' M' : v >= 1e4 ? (v / 1e3).toFixed(1) + ' k' : Math.round(v).toLocaleString('en-US'),
    dur: (ms) => ms == null ? MISSING : ms < 1000 ? Math.round(ms) + ' ms' : ms < 60000 ? (ms / 1000).toFixed(ms < 10000 ? 2 : 1) + ' s' : ms < 3600000 ? (ms / 60000).toFixed(1) + ' min' : (ms / 3600000).toFixed(1) + ' h',
    bytes: (b) => { if (b == null) return MISSING; const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB']; let i = 0; while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; } return (i ? b.toFixed(2) : String(Math.round(b))) + ' ' + u[i]; },
    clock: (d) => !okDate(d) ? MISSING : new Date(d).toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', second: '2-digit' }),
    day: (d) => !okDate(d) ? MISSING : new Date(d).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }),
    date: (d) => !okDate(d) ? MISSING : new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' }),
    ago: (d, now = Date.now()) => { if (!okDate(d)) return MISSING; const s = Math.max(0, (now - new Date(d).getTime()) / 1000); return s < 60 ? Math.round(s) + ' s ago' : s < 3600 ? Math.round(s / 60) + ' min ago' : s < 86400 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' d ago'; },
  };

  /* ---------- Theme and skin. Chosen in the account menu or account settings, never in the top bar. ---------- */
  const theme = {
    get: () => store.get('theme') || 'system',
    set(t) { if (t === 'light' || t === 'dark') root.setAttribute('data-app-theme', t); else { t = 'system'; root.removeAttribute('data-app-theme'); } store.set('theme', t); },
  };
  const FILTERS = [['sk-line', '-2%', '-6%', '104%', '112%', 0.022, 2, 4, 3.2], ['sk-line-s', '-15%', '-45%', '130%', '190%', 0.045, 2, 11, 2.4], ['sk-wash', '-3%', '-15%', '106%', '130%', 0.016, 2, 7, 9], ['sk-wash-s', '-15%', '-45%', '130%', '190%', 0.03, 2, 23, 5], ['sk-scribble', '-10%', '-45%', '120%', '190%', 0.09, 1, 2, 2]];
  const ensureFilters = () => {
    if ($('#sk-line')) return;
    const NS = 'http://www.w3.org/2000/svg', el = (n, a) => { const e = document.createElementNS(NS, n); Object.entries(a).forEach(([k, v]) => e.setAttribute(k, v)); return e; };
    const svg = el('svg', { width: 0, height: 0, 'aria-hidden': 'true', focusable: 'false', style: 'position:absolute' }), defs = el('defs', {});
    FILTERS.forEach(([id, x, y, w, h, freq, oct, seed, scale]) => {
      const f = el('filter', { id, x, y, width: w, height: h, 'color-interpolation-filters': 'sRGB' });
      f.append(el('feTurbulence', { type: 'fractalNoise', baseFrequency: freq, numOctaves: oct, seed }), el('feDisplacementMap', { in: 'SourceGraphic', scale, xChannelSelector: 'R', yChannelSelector: 'G' }));
      defs.append(f);
    });
    svg.append(defs); document.body.prepend(svg);
  };
  const skin = {
    get: () => store.get('skin') === 'sketch' ? 'sketch' : 'instrument',
    set(k) { k = k === 'sketch' ? 'sketch' : 'instrument'; root.setAttribute('data-skin', k); if (k === 'sketch') ensureFilters(); store.set('skin', k); },
  };

  /* ---------- Entity colours. One kind of thing is coloured per app, and each one keeps its slot everywhere. ---------- */
  const SLOTS = ['s1', 's2', 's3', 's4', 's5', 's6'];
  const entities = {
    kind: null, map: new Map(),
    /* list: [{ key, label, slot? }]. A slot that the server stored wins; the rest are assigned in list order.
       Past six, entities share the grey "other" slot: group them or show them without colour. */
    define(kind, list) {
      if (this.kind && this.kind !== kind) throw new Error(`Kit.entities: "${this.kind}" is already the coloured kind in this app. Only one kind of entity gets colour.`);
      this.kind = kind;
      const taken = new Set(list.map((e) => e.slot).filter((s) => SLOTS.includes(s)));
      const free = SLOTS.filter((s) => !taken.has(s));
      list.forEach((e) => { if (this.map.has(e.key)) return; this.map.set(e.key, { key: e.key, label: e.label || e.key, slot: SLOTS.includes(e.slot) ? e.slot : (free.shift() || 'so') }); });
      return this;
    },
    get(key) { return this.map.get(key) || { key, label: key, slot: 'so' }; },
    slot(key) { return this.get(key).slot; },
    label(key) { return this.get(key).label; },
    all() { return Array.from(this.map.values()); },
    /* The small square that precedes an entity name in tables, legends and tooltips. */
    key(key) { return `<i class="key bg-${this.slot(key)}"></i>`; },
    name(key, cls = '') { return `<span class="ent ${cls}">${this.key(key)}${esc(this.label(key))}</span>`; },
    /* keys: which entities (default all). failed: a label adds the hatched failure key that Kit.bars uses. */
    legend(keys, failed) { return `<div class="legend">${(keys || this.all().map((e) => e.key)).map((k) => `<span>${this.key(k)}${esc(this.label(k))}</span>`).join('')}${failed ? `<span><i class="key hatch-bad"></i>${esc(failed)}</span>` : ''}</div>`; },
  };

  /* ---------- Status. One vocabulary per app: every status word maps to one kind, declared once. ---------- */
  const KINDS = ['good', 'warn', 'bad', 'run', 'off'];
  const words = new Map(Object.entries({ running: 'good', ready: 'good', healthy: 'good', active: 'good', enabled: 'good', completed: 'good', succeeded: 'good', passed: 'good', valid: 'good', verified: 'good', failed: 'bad', error: 'bad', refused: 'bad', revoked: 'bad', interrupted: 'bad', down: 'bad', review: 'warn', degraded: 'warn', paused: 'warn', expiring: 'warn', expired: 'warn', pending: 'warn', stopped: 'off', disabled: 'off', off: 'off', unknown: 'off', 'in flight': 'run', 'in progress': 'run', queued: '', waiting: '', syncing: 'run', loading: 'run' }));
  const status = {
    define(map) { Object.entries(map).forEach(([w, k]) => { if (!KINDS.includes(k) && k !== '') throw new Error(`Kit.status: "${k}" is not a status kind (${KINDS.join(', ')}).`); words.set(w.toLowerCase(), k); }); },
    kind(label) { const k = words.get(String(label).toLowerCase()); if (k === undefined) console.warn(`Kit.status: "${label}" has no declared kind. Add it with Kit.status.define().`); return k || ''; },
  };
  /* cls: extra text classes, for example 'strong' for the name line of a tile. */
  const state = (label, kind, cls = '') => `<span class="state ${cls}"><i class="mk ${kind ?? status.kind(label)}"></i>${esc(label)}</span>`;
  const pill = (label, kind) => { const k = kind ?? status.kind(label); return `<span class="pill ${k}">${k && k !== 'run' ? `<i class="mk ${k}"></i>` : ''}${esc(label)}</span>`; };
  const tag = (label) => `<span class="pill plain">${esc(label)}</span>`;

  /* ---------- Markup builders ---------- */
  const icons = {
    x: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>',
    chev: '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>',
    bell: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10 21h4"/></svg>',
    copy: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>',
    check: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="m5 12 5 5 9-10"/></svg>',
    search: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
    key: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3"/></svg>',
    more: '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>',
  };
  const icon = (name) => icons[name] || '';

  /* rows: [[label, valueHtml]] */
  const kv = (rows, labelWidth) => `<dl class="kv"${labelWidth ? ` style="--kw:${+labelWidth}px"` : ''}>${rows.filter(Boolean).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
  /* options: [[value, label]]. Clicking a choice calls the "seg" action with data-name and data-val. */
  const seg = (name, options, value, cls = '') => `<div class="seg ${cls}" role="group" aria-label="${esc(name)}">${options.map(([v, l]) => `<button type="button" id="seg-${esc(String(name).replace(/\W+/g, '-'))}-${esc(String(v).replace(/\W+/g, '-'))}" data-act="seg" data-name="${esc(name)}" data-val="${esc(v)}" aria-pressed="${v === value}">${esc(l)}</button>`).join('')}</div>`;
  /* items: [{ id, label, href?, note? }]. With href the tabs are links (one page per tab); without, they call the "tab" action. */
  const tabs = (label, items, current) => `<nav class="tabs" aria-label="${esc(label)}">${items.map((t) => t.href ? `<a href="${esc(t.href)}"${t.id === current ? ' aria-current="page"' : ''}>${esc(t.label)}${t.note ? `<i>${esc(t.note)}</i>` : ''}</a>` : `<button type="button" data-act="tab" data-name="${esc(label)}" data-val="${esc(t.id)}" aria-selected="${t.id === current}">${esc(t.label)}${t.note ? `<i>${esc(t.note)}</i>` : ''}</button>`).join('')}</nav>`;
  /* cols: [{ h, r?: right-aligned number, sort?: key, w?: css width }]; rows: arrays of cell html, or { cells, attrs }.
     opts: { name, sorted, dir, empty, emptyHtml (for example Kit.blank with a Clear filters button), cls, scroll: label (wide table: keyboard-scrollable region) }. A sortable header calls the "sort" action; give each table on a page its own name. */
  const table = (cols, rows, opts = {}) => {
    const head = cols.map((c) => `<th scope="col"${c.r ? ' class="r"' : ''}${c.w ? ` style="width:${esc(c.w)}"` : ''}>${c.sort ? `<button type="button" class="sort" id="sort-${esc(opts.name || 't')}-${esc(c.sort)}" data-act="sort" data-name="${esc(opts.name || '')}" data-val="${esc(c.sort)}" aria-pressed="${opts.sorted === c.sort}">${esc(c.h)}${opts.sorted === c.sort ? (opts.dir > 0 ? ' ↑' : ' ↓') : ''}</button>` : esc(c.h)}</th>`).join('');
    const body = rows.map((r) => { const cells = r.cells || r; return `<tr ${r.attrs || ''}>${cells.map((c, i) => `<td${cols[i] && cols[i].r ? ' class="r num"' : ''}>${c ?? MISSING}</td>`).join('')}</tr>`; }).join('');
    return `<div class="tbl-wrap"${opts.scroll ? ` tabindex="0" role="region" aria-label="${esc(opts.scroll)}"` : ''}><table class="tbl ${opts.cls || ''}"><thead><tr>${head}</tr></thead><tbody>${body || `<tr><td colspan="${cols.length}" class="empty">${opts.emptyHtml || esc(opts.empty || 'Nothing to show.')}</td></tr>`}</tbody></table></div>`;
  };
  const sortRows = (rows, key, dir = 1) => rows.slice().sort((a, b) => { const x = a[key], y = b[key]; return dir * (x == null ? -1 : y == null ? 1 : typeof x === 'number' ? x - y : String(x).localeCompare(String(y))); });
  const skeleton = (lines = 3) => `<div class="stack" aria-busy="true" aria-label="Loading">${Array.from({ length: lines }, (_, i) => `<span class="skel ${['w60', 'w80', 'w40', 'w25'][i % 4]}"></span>`).join('')}</div>`;
  /* A placeholder with the final height of a chart or panel body. */
  const skeletonBlock = (height) => `<span class="skel block" style="height:${+height}px" aria-busy="true" aria-label="Loading"></span>`;
  /* p: { label, pct, live?: width binding (0-100) }. live.js keeps aria-valuenow current. Leave pct out for work of unknown length. */
  const progress = (p) => p.pct == null && !p.live ? `<div class="progress indet" role="progressbar" aria-label="${esc(p.label)}"><i></i></div>` : `<div class="progress" role="progressbar" aria-label="${esc(p.label)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(p.pct ?? 0)}"><i${p.live ? ` data-live-w="${esc(p.live)}"` : ''} style="width:${Math.max(0, Math.min(100, p.pct ?? 0))}%"></i></div>`;
  const blank = (title, text, actionHtml = '', bad = false) => `<div class="blank ${bad ? 'bad' : ''}"><span class="h3">${esc(title)}</span>${text ? `<span>${esc(text)}</span>` : ''}${actionHtml}</div>`;

  /* Gauge: a reading with its unit, a ticked track and the range underneath.
     g: { label, entity?: key (adds its colour key before the label), value, unit, pct, lo, hi, limit?: 0-100, warn?, sm?, live?: binding for the value, fmt?: formatter name for the live value, liveW?: binding for the fill width (0-100) } */
  const gauge = (g) => {
    const w = Math.max(0, Math.min(100, g.pct ?? 0));
    return `<div class="gauge ${g.sm ? 'sm' : ''} ${g.warn ? 'warn' : ''}"><span class="cap">${g.entity ? entities.key(g.entity) : ''}${esc(g.label)}</span><span class="val"><b${g.live ? ` data-live="${esc(g.live)}"${g.fmt ? ` data-fmt="${esc(g.fmt)}"` : ''}` : ''}>${esc(g.value ?? MISSING)}</b><i> ${esc(g.unit ?? '')}</i></span><span class="track" role="img" aria-label="${esc(g.label)}, range ${esc(g.lo)} to ${esc(g.hi)}"><span class="fill"${g.liveW || g.live ? ` data-live-w="${esc(g.liveW || g.live)}"` : ''} style="width:${w}%"></span>${g.limit != null ? `<span class="limit" style="left:${+g.limit}%"></span>` : ''}</span><span class="range"><span>${esc(g.lo)}</span><span${g.warn ? ' class="warn-t"' : ''}>${esc(g.hi)}</span></span></div>`;
  };
  /* Allocation bar drawn to scale. a: { label, unit, total, digits?: decimals (default 2; 0 for counts), parts: [{ entity, value } | { name, value }] }.
     Parts that are entities take their registry colour; anything else is grey "other". */
  const alloc = (a) => {
    const parts = a.parts.filter((p) => p.value > 0).map((p) => ({ name: p.entity ? entities.label(p.entity) : p.name, slot: p.entity ? entities.slot(p.entity) : 'so', v: p.value }));
    const used = parts.reduce((s, p) => s + p.v, 0), free = Math.max(0, a.total - used), u = a.unit, dg = a.digits ?? 2;
    const tip = (name, v) => `${esc(name)}|${v.toFixed(dg)} ${esc(u)}|${fmt.pct(v, a.total)} of ${a.total.toFixed(dg)} ${esc(u)}`;
    return `<div class="stack" style="--g:8px"><div class="alloc" role="img" aria-label="${esc(a.label)}: ${parts.map((p) => `${esc(p.name)} ${p.v.toFixed(dg)}`).join(', ')}, free ${free.toFixed(dg)} of ${a.total.toFixed(dg)} ${esc(u)}">${parts.map((p) => `<span class="bg-${p.slot}" style="flex:${p.v}" data-tip="${tip(p.name, p.v)}"></span>`).join('')}<span class="free" style="flex:${free}" data-tip="${tip('Free', free)}"></span></div><div class="legend">${parts.map((p) => `<span><i class="key bg-${p.slot}"></i>${esc(p.name)} <b>${p.v.toFixed(dg)}</b></span>`).join('')}<span class="dim">free <b>${free.toFixed(dg)} ${esc(u)}</b></span></div></div>`;
  };
  const sharebar = (pct) => `<span class="sharebar"><i style="width:${Math.max(0, Math.min(100, pct)).toFixed(1)}%"></i></span>`;
  /* Stacked bars over time, one plot and one scale. Failed counts sit hatched at the base of each bar.
     c: { label, unit, buckets: [{ label, parts: { entityKey: n }, failed?: n, missing?: true }], axis: [startLabel, midLabel, endLabel], scope?: entityKey }.
     A bucket with no data is { label, missing: true }: it draws no bar. A null in a line or sparkline leaves a gap. */
  const bars = (c) => {
    const keys = c.scope ? [c.scope] : entities.all().map((e) => e.key);
    const total = (b) => keys.reduce((s, k) => s + (b.parts[k] || 0), 0);
    const max = Math.max(1, ...c.buckets.filter((b) => !b.missing).map(total)), h = (v) => (100 * v / max).toFixed(2), unit = c.unit || 'events';
    const cols = c.buckets.map((b) => {
      if (b.missing) return `<div class="b" data-tip="${esc('No data|' + b.label)}"></div>`;   // not collected: no bar, never a zero
      const t = total(b), bad = Math.min(t, b.failed || 0); let left = bad;
      const segs = keys.map((k) => { const n = b.parts[k] || 0, f = Math.min(n, left); left -= f; return n - f > 0 ? `<i class="bg-${entities.slot(k)}" style="height:${h(n - f)}%"></i>` : ''; }).join('');
      const tip = [`${fmt.int(t)} ${unit}`, b.label].concat(keys.filter((k) => b.parts[k]).map((k) => `[${entities.slot(k)}] ${entities.label(k)}: ${fmt.int(b.parts[k])}`), [`[fail] Failed: ${bad ? `${fmt.int(bad)} (${fmt.pct(bad, t)})` : '0'}`]).map(esc).join('|');
      return `<div class="b" data-tip="${tip}">${bad ? `<i class="fail" style="height:${h(bad)}%"></i>` : ''}${segs}</div>`;
    }).join('');
    return `<div class="chart barchart" data-step tabindex="0" role="group" aria-label="${esc(c.label)}. Use the left and right arrow keys to step through the bars."><div class="yrow"><div class="yax"><span>${fmt.int(max)}</span><span>${fmt.int(Math.round(max / 2))}</span><span>0</span></div><div class="plot">${cols}</div></div><div class="yrow"><div class="yax"></div><div class="xax">${(c.axis || []).map((l) => `<span>${esc(l)}</span>`).join('')}</div></div></div>`;
  };
  /* Lanes: one row per entity, one tick per event. c: { rows: [{ entity, href?, ticks: [{ x: 0-1, fail?, tip? }], live? }], times: [labels], counts: [totalLabel, failedLabel] } */
  const lanes = (c) => {
    const rows = c.rows.map((r) => {
      const fails = r.ticks.filter((t) => t.fail).length;
      const marks = r.ticks.map((t) => `<line vector-effect="non-scaling-stroke" stroke-width="3" x1="${(t.x * 600).toFixed(1)}" x2="${(t.x * 600).toFixed(1)}" y1="${t.fail ? 0 : 4}" y2="${t.fail ? 20 : 16}" class="${t.fail ? 'lane-x' : 'lane-t'}"/>`).join('');
      const name = r.href ? `<a class="plainlink" href="${esc(r.href)}">${esc(entities.label(r.entity))}</a>` : `<span>${esc(entities.label(r.entity))}</span>`;
      return `${name}<div class="chart"><svg viewBox="0 0 600 20" preserveAspectRatio="none" aria-hidden="true">${marks}</svg></div><span class="n">${r.ticks.length}</span><span class="n ${fails ? 'bad-t' : 'dim'}">${fails}</span>`;
    }).join('');
    const times = (c.times || []).map((t, i, a) => i === a.length - 1 ? `<span>${esc(t)}</span>` : `<span style="left:${(100 * (i + 0.5) / a.length).toFixed(1)}%">${esc(t)}</span>`).join('');
    return `<div class="lanes"><span></span><span></span><span class="hdr">${esc((c.counts || ['events', 'failed'])[0])}</span><span class="hdr">${esc((c.counts || ['events', 'failed'])[1])}</span>${rows}<span></span><div class="times" aria-hidden="true">${times}</div><span></span><span></span></div>`;
  };
  /* Small line chart, one y scale. c: { id, title, lo, hi, loLabel, hiLabel, area?, series: [{ name, values, fmt, entity? }] }.
     At most two plain series (the reading in the accent, a companion dashed in ink) or one line per entity. */
  const charts = new Map();
  const line = (c) => {
    const n = c.series[0].values.length, span = (c.hi - c.lo) || 1, y = (v) => (40 - 38 * (v - c.lo) / span).toFixed(2), x = (i) => (300 * i / Math.max(1, n - 1)).toFixed(2);
    const d = (vals) => vals.map((v, i) => v == null ? '' : (i && vals[i - 1] != null ? 'L' : 'M') + x(i) + ' ' + y(v)).join('');   // a null leaves a gap
    const lastOf = (vals) => { for (let i = vals.length - 1; i >= 0; i--) if (vals[i] != null) return vals[i]; return null; };
    const cls = (s, k) => s.entity ? `line-e st-${entities.slot(s.entity)}` : k ? 'line-b' : 'line-a';
    charts.set(c.id, c);
    const key = (s, k) => s.entity ? entities.key(s.entity) : c.series.length > 1 ? `<i class="key ${k ? 'key-b' : 'key-a'}"></i>` : '';
    return `<figure class="mini"><figcaption><span class="h3">${esc(c.title)}</span><span class="num">${c.series.map((s, k) => `${key(s, k)}${c.series.length > 1 ? esc(s.name) + ' ' : ''}${c.series.length > 2 ? '' : `<b>${esc(lastOf(s.values) == null ? MISSING : s.fmt(lastOf(s.values)))}</b>`}`).join(' &nbsp; ')}</span></figcaption><div class="yrow"><div class="yax"><span>${esc(c.hiLabel)}</span><span>${esc(c.loLabel)}</span></div><div class="chart linechart" data-line="${esc(c.id)}"><svg viewBox="0 0 300 42" preserveAspectRatio="none" aria-hidden="true"><path class="gridline" vector-effect="non-scaling-stroke" d="M0 2H300M0 21H300M0 40H300"/>${c.area && c.series[0].values.every((v) => v != null) ? `<path class="area-a" d="${d(c.series[0].values)}L300 40L0 40Z"/>` : ''}${c.series.map((s, k) => `<path class="${cls(s, k)}" vector-effect="non-scaling-stroke" d="${d(s.values)}"/>`).join('')}</svg><span class="crossline" hidden></span></div></div></figure>`;
  };
  const spark = (values) => { const real = values.filter((v) => v != null), lo = Math.min(...real), hi = Math.max(...real), n = values.length; return `<svg class="spark" viewBox="0 0 72 18" preserveAspectRatio="none" aria-hidden="true"><path d="${values.map((v, i) => v == null ? '' : (i && values[i - 1] != null ? 'L' : 'M') + (72 * i / Math.max(1, n - 1)).toFixed(1) + ' ' + (16 - 14 * (v - lo) / Math.max(1e-9, hi - lo)).toFixed(1)).join('')}"/></svg>`; };
  /* Phases of one operation, to scale. parts: [{ label, value }] (at most four), unit formatter optional. */
  const timing = (parts, f = fmt.dur) => `<div class="stack" style="--g:6px"><div class="timing" role="img" aria-label="${parts.map((p) => `${esc(p.label)} ${esc(f(p.value))}`).join(', ')}">${parts.map((p) => `<span style="flex:${Math.max(p.value, 0.0001)}" data-tip="${esc(p.label)}|${esc(f(p.value))}"></span>`).join('')}</div><div class="legend">${parts.map((p, i) => `<span><i class="key ph-${i + 1}"></i>${esc(p.label)} <b>${esc(f(p.value))}</b></span>`).join('')}</div></div>`;

  /* ---------- Tooltips: data-tip="Lead|row|row". A row "[s1] label: value" gets a colour key; "[fail]" the hatched one. ---------- */
  const tipEl = () => $('#tip') || document.body.appendChild(Object.assign(document.createElement('div'), { id: 'tip', hidden: true, role: 'tooltip' }));
  const tip = {
    show(x, y, lead, rows = []) {
      const t = tipEl(); t.textContent = '';
      t.append(Object.assign(document.createElement('b'), { textContent: lead }));
      rows.forEach((r) => {
        const m = /^\[(\w+)\]\s*(.*)$/.exec(r), text = m ? m[2] : r, cut = text.lastIndexOf(': '), d = document.createElement('div');
        if (cut < 0 && !m) { d.textContent = text; t.append(d); return; }
        d.className = 'trow'; const l = document.createElement('span'), v = document.createElement('span');
        if (m) { const k = document.createElement('i'); k.className = m[1] === 'fail' ? 'sq hatch-bad' : 'sq bg-' + m[1]; l.append(k); }
        l.append(cut < 0 ? text : text.slice(0, cut)); v.textContent = cut < 0 ? '' : text.slice(cut + 2); d.append(l, v); t.append(d);
      });
      t.hidden = false;
      const w = t.offsetWidth, h = t.offsetHeight;
      t.style.left = Math.max(8, Math.min(window.innerWidth - w - 8, x + 14)) + 'px';
      t.style.top = Math.max(8, Math.min(window.innerHeight - h - 8, y + 14)) + 'px';
    },
    hide() { const t = $('#tip'); if (t) t.hidden = true; $$('.bar-on').forEach((e) => e.classList.remove('bar-on')); $$('.crossline').forEach((e) => { e.hidden = true; }); },
    from(el, x, y) { const [lead, ...rows] = el.dataset.tip.split('|'); if (x == null) { const r = el.getBoundingClientRect(); x = r.left; y = r.bottom - 8; } this.show(x, y, lead, rows); },
  };

  /* ---------- Toasts. basic 15 s, warning 30 s, critical stays until dismissed. Hover or focus pauses the timer. ---------- */
  const LIFE = { basic: 15000, warning: 30000, critical: 0 };
  const toast = (message, opts = {}) => {
    const tone = LIFE[opts.tone] === undefined ? 'basic' : opts.tone;
    const host = $('#toasts') || document.body.appendChild(Object.assign(document.createElement('div'), { id: 'toasts' }));
    host.setAttribute('aria-live', 'polite');
    const el = document.createElement('div'); el.className = 'toast'; el.setAttribute('role', tone === 'critical' ? 'alert' : 'status');
    el.innerHTML = `${tone === 'basic' ? '' : `<i class="mk ${tone === 'critical' ? 'bad' : 'warn'}"></i>`}<span>${esc(message)}</span>${opts.action ? `<button type="button" class="linkbtn" data-toast-act>${esc(opts.action.label)}</button>` : ''}<button type="button" class="linkbtn" data-toast-x>Dismiss</button>`;
    let timer = null, left = LIFE[tone], since = 0;
    const onHide = () => (document.hidden ? hold() : arm());
    const close = () => { clearTimeout(timer); document.removeEventListener('visibilitychange', onHide); el.remove(); };
    const arm = () => { if (left && !document.hidden) { clearTimeout(timer); since = Date.now(); timer = setTimeout(close, left); } };
    const hold = () => { if (timer) { clearTimeout(timer); timer = null; left = Math.max(1000, left - (Date.now() - since)); } };
    el.addEventListener('mouseenter', hold); el.addEventListener('mouseleave', arm); el.addEventListener('focusin', hold); el.addEventListener('focusout', arm);
    document.addEventListener('visibilitychange', onHide);
    el.addEventListener('click', (e) => { if (e.target.closest('[data-toast-x]')) close(); else if (e.target.closest('[data-toast-act]')) { close(); opts.action.run(); } });
    host.append(el); arm(); return close;
  };

  /* ---------- Dialogs and sheets. They stack: a review opened from a sheet sits on top and returns to it. ---------- */
  const open = [];   // [{ el, opener, onClose }], top of the stack last
  const dialog = {
    /* o: { title, body: html, footer: html, sheet?: true for the side detail sheet, onClose? } */
    open(o) {
      const d = document.body.appendChild(document.createElement('dialog')), n = open.length;
      d.id = n ? 'dlg-' + n : 'dlg';
      d.className = o.sheet ? 'sheet' : 'dlg';
      d.innerHTML = `<div class="inner"><div class="dhd"><h2 id="${d.id}-title">${esc(o.title)}</h2><button type="button" class="iconbtn" data-act="dialog-close" aria-label="Close">${icon('x')}</button></div><div class="dbd">${o.body || ''}</div>${o.footer ? `<div class="dft">${o.footer}</div>` : ''}</div>`;
      d.setAttribute('aria-labelledby', d.id + '-title');
      open.push({ el: d, opener: document.activeElement, onClose: o.onClose || null });
      d.addEventListener('cancel', (e) => { e.preventDefault(); dialog.close(false); });   // Esc
      d.addEventListener('click', (e) => { if (e.target === d) dialog.close(false); });     // backdrop
      d.showModal();
      return d;
    },
    /* Closes the top dialog. `result` reaches its onClose. */
    close(result) { const top = open.pop(); if (!top) return; top.el.close(); top.el.remove(); if (top.opener && top.opener.focus) top.opener.focus(); if (top.onClose) top.onClose(result); },
    get current() { return open.length ? open[open.length - 1].el : null; },
  };
  /* The review every state-changing action goes through. Resolves true when approved.
     r: { title, lead?, facts?: [[label, html]], changes?: [[label, from, to]], steps?: [text], impact?, rollback?,
          confirm: button label, dismiss?: label of the other button (default "Cancel"; say "Keep job" when the action itself is a cancel),
          danger?, typeToConfirm?: text the person must type } */
  const review = (r) => new Promise((resolve) => {
    const body = [
      `<p>${esc(r.lead || 'Nothing runs until you approve.')}</p>`,
      r.facts ? kv(r.facts) : '',
      r.changes && r.changes.length ? `<div class="well stack" style="--g:6px"><span class="cap">Settings that change</span><div class="diff">${r.changes.map(([k, a, b]) => `<span class="k">${esc(k)}</span><span><del>${esc(a)}</del> → <ins>${esc(b)}</ins></span>`).join('')}</div></div>` : '',
      r.steps && r.steps.length ? `<div class="stack" style="--g:6px"><span class="cap">What will run, in order</span><ol class="steps">${r.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol></div>` : '',
      r.impact ? `<p class="notice ${r.danger ? 'bad' : 'warn'}"><b>Impact.</b> ${esc(r.impact)}</p>` : '',
      r.rollback ? `<p class="cap"><b>Rollback.</b> ${esc(r.rollback)}</p>` : '',
      r.typeToConfirm ? `<label class="field">Type <b>${esc(r.typeToConfirm)}</b> to confirm<input class="input" data-type-confirm autocomplete="off" spellcheck="false"></label>` : '',
    ].join('');
    const footer = `<button type="button" class="btn" data-act="dialog-close">${esc(r.dismiss || 'Cancel')}</button><button type="button" class="btn ${r.danger ? 'danger-fill' : 'primary'}" data-ok data-act="dialog-ok"${r.typeToConfirm ? ' disabled' : ''}>${esc(r.confirm)}</button>`;
    const d = dialog.open({ title: r.title, body, footer, onClose: (ok) => resolve(ok === true) });
    if (r.typeToConfirm) { const inp = $('[data-type-confirm]', d); inp.addEventListener('input', () => { $('[data-ok]', d).disabled = inp.value.trim() !== r.typeToConfirm; }); inp.focus(); }
  });

  /* A short form in a dialog: name a passkey, confirm a code, enter the password again, change a password.
     f: { title, lead?, fields: [{ name, label, type?, value?, help?, required?, autocomplete?, cls?, options?: [[value, label]] }],
          submit: button label, danger?, note?: text shown as a warning notice, run?: async (values) => result }
     With run, the dialog stays open while it works, shows the message of a thrown error, and closes when it succeeds.
     Resolves to run's result (or the values without run), or null when dismissed. Opens on top of a sheet or another dialog. */
  const ask = (f) => new Promise((resolve) => {
    const field = (x, i) => `<label class="field">${esc(x.label)}${x.options ? `<select class="input" name="${esc(x.name)}" id="ask-${i}">${x.options.map(([v, l]) => `<option value="${esc(v)}"${v === x.value ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>` : `<input class="input ${x.cls || ''}" name="${esc(x.name)}" id="ask-${i}" type="${esc(x.type || 'text')}" value="${esc(x.value ?? '')}"${x.required === false ? '' : ' required'}${x.autocomplete ? ` autocomplete="${esc(x.autocomplete)}"` : ' autocomplete="off"'} spellcheck="false">`}${x.help ? `<span class="help">${esc(x.help)}</span>` : ''}</label>`;
    const body = `<form class="stack" novalidate>${f.lead ? `<p>${esc(f.lead)}</p>` : ''}${f.note ? `<p class="notice ${f.danger ? 'bad' : 'warn'}">${esc(f.note)}</p>` : ''}<p class="notice bad" role="alert" data-ask-error hidden></p>${f.fields.map(field).join('')}<div class="formrow"><button type="button" class="btn" data-act="dialog-close">Cancel</button><button type="submit" class="btn ${f.danger ? 'danger-fill' : 'primary'}">${esc(f.submit)}</button></div></form>`;
    let settled = false;
    const d = dialog.open({ title: f.title, body, onClose: () => { if (!settled) resolve(null); } });
    const form = $('form', d), err = $('[data-ask-error]', d), go = $('button[type="submit"]', d);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const values = Object.fromEntries(new FormData(form).entries());
      const empty = f.fields.find((x) => x.required !== false && !String(values[x.name] ?? '').trim());
      if (empty) { err.textContent = `Enter ${empty.label.toLowerCase()}.`; err.hidden = false; form.elements[empty.name].focus(); return; }
      if (!f.run) { settled = true; dialog.close(); resolve(values); return; }
      go.disabled = true; err.hidden = true;
      try { const result = await f.run(values); settled = true; dialog.close(); resolve(result === undefined ? values : result); }
      catch (ex) { go.disabled = false; err.textContent = ex.message || 'That did not work. Try again.'; err.hidden = false; }
    });
    const first = $('input, select', form); if (first) first.focus();
  });

  /* ---------- Actions and routing ---------- */
  const acts = new Map();
  const on = (name, fn) => { acts.set(name, fn); return api; };
  const router = {
    routes: {}, home: null, current: null,
    /* routes: { name: { title, nav?, render(params) -> html, after?(params) } }. The hash is #name or #name/param/param. */
    start(routes, home) { this.routes = routes; this.home = home || Object.keys(routes)[0]; window.addEventListener('hashchange', () => this.go()); this.go(); },
    parse() { const [name, ...params] = decodeURIComponent(location.hash.slice(1)).split('/'); return this.routes[name] ? { name, params } : { name: this.home, params: [] }; },
    go() { this.current = this.parse(); this.paint(true); },
    /* Re-render the current route after a state change, keeping scroll position and focus. */
    refresh() { if (this.current) this.paint(false); },
    paint(fresh) {
      const { name, params } = this.current, r = this.routes[name], main = $('#main');
      const act = document.activeElement, keep = !fresh && act && act.id ? act.id : null, top = main.scrollTop;
      const caret = keep && typeof act.selectionStart === 'number' ? [act.selectionStart, act.selectionEnd] : null;
      tip.hide();
      const title = typeof r.title === 'function' ? r.title(params) : r.title;
      const h1 = $('#page-title'); if (h1) h1.textContent = title;
      const sub = $('#page-sub'); if (sub) sub.textContent = (typeof r.sub === 'function' ? r.sub(params) : r.sub) || '';
      const actions = $('#page-actions'); if (actions) actions.innerHTML = r.actions ? r.actions(params) : '';
      document.title = `${title} · ${root.dataset.appName || app()}`;
      main.innerHTML = r.render(params);
      $$('[data-nav]').forEach((a) => { if (a.dataset.nav === (r.nav || name)) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
      if (fresh) { main.scrollTop = 0; main.focus({ preventScroll: true }); } else { main.scrollTop = top; const back = keep && $('#' + CSS.escape(keep)); if (back) { back.focus({ preventScroll: true }); if (caret && back.setSelectionRange) { try { back.setSelectionRange(caret[0], caret[1]); } catch (e) { /* not a text field */ } } } }
      if (r.after) r.after(params);
      document.dispatchEvent(new CustomEvent('kit:render', { detail: { name, params } }));
    },
  };

  /* ---------- JSON requests. Same-origin, cookie session, one header that a cross-site form cannot send. ---------- */
  /* Kit.request.standIn = async (url, opts) => data | undefined lets sample data answer before the backend exists:
     return data to answer, throw { code, message } to fail, return undefined to let the real request go out. */
  const request = async (url, opts = {}) => {
    if (request.standIn) { const answer = await request.standIn(url, opts); if (answer !== undefined) return answer; }
    let res;
    try { res = await fetch(url, { method: opts.method || (opts.body ? 'POST' : 'GET'), credentials: 'same-origin', headers: Object.assign({ Accept: 'application/json', 'X-Requested-With': 'fetch' }, opts.body ? { 'Content-Type': 'application/json' } : {}), body: opts.body ? JSON.stringify(opts.body) : undefined, signal: opts.signal }); }
    catch (e) { throw Object.assign(new Error('The server could not be reached. Check the connection and try again.'), { code: 'network' }); }
    let data = null; try { data = await res.json(); } catch (e) { /* empty body */ }
    /* 401 with code "unauthorized" (or no body) means the session is gone. Other 401s (a wrong password or code) are ordinary errors. */
    if (res.status === 401 && !opts.auth && (!data || !data.code || data.code === 'unauthorized')) document.dispatchEvent(new CustomEvent('kit:signed-out'));
    if (!res.ok) throw Object.assign(new Error((data && data.message) || `The request failed (${res.status}).`), { code: (data && data.code) || 'http_' + res.status, status: res.status, data });
    return data;
  };

  /* ---------- Document-level behaviour ---------- */
  const closeMenus = (except) => $$('.menu:not([hidden])').forEach((m) => { if (m !== except && m.dataset.auto !== 'off') { m.hidden = true; const b = $(`[data-menu="${m.id}"]`); if (b) b.setAttribute('aria-expanded', 'false'); } });
  const stepTip = (chart, i) => { const cols = $$('.b', chart); i = Math.max(0, Math.min(cols.length - 1, i)); chart.dataset.i = i; cols.forEach((c, k) => c.classList.toggle('bar-on', k === i)); tip.from(cols[i]); };
  const init = () => {
    theme.set(theme.get()); if (root.dataset.skin === 'sketch' || store.get('skin') === 'sketch') skin.set('sketch');
    document.addEventListener('click', (e) => {
      const menuBtn = e.target.closest('[data-menu]');
      if (menuBtn) { const m = document.getElementById(menuBtn.dataset.menu), open = m.hidden; closeMenus(m); m.hidden = !open; menuBtn.setAttribute('aria-expanded', String(open)); if (open) { const first = $('[role="menuitem"], input, button', m); if (first) first.focus(); } return; }
      if (!e.target.closest('.menu')) closeMenus(); else if (e.target.closest('[role="menuitem"]')) closeMenus();
      const copy = e.target.closest('[data-copy]');
      if (copy && navigator.clipboard) { navigator.clipboard.writeText(copy.dataset.copy).then(() => { const iconOnly = copy.classList.contains('copy'), label = copy.innerHTML; copy.classList.add('done'); copy.innerHTML = iconOnly ? icon('check') : 'Copied'; setTimeout(() => { copy.classList.remove('done'); copy.innerHTML = iconOnly ? icon('copy') : label; }, 1500); }).catch(() => toast('Copying is blocked in this browser. Select the text and copy it by hand.', { tone: 'warning' })); return; }
      const reveal = e.target.closest('[data-reveal]');
      if (reveal) { const inp = document.getElementById(reveal.dataset.reveal), show = inp.type === 'password'; inp.type = show ? 'text' : 'password'; reveal.textContent = show ? 'Hide' : 'Show'; reveal.setAttribute('aria-pressed', String(show)); return; }
      const el = e.target.closest('[data-act]'); if (!el) return;
      const name = el.dataset.act;
      if (name === 'dialog-close') { dialog.close(false); return; }
      if (name === 'dialog-ok') { dialog.close(true); return; }
      const fn = acts.get(name); if (fn) { if (el.tagName === 'A' && el.getAttribute('href') === '#') e.preventDefault(); fn(el, e); } else console.warn(`Kit: no handler for data-act="${name}". Register it with Kit.on().`);
    });
    /* data-input="name" on a field calls the action on every input event (search boxes, live filters). Give the field an id so refresh keeps the caret. */
    document.addEventListener('input', (e) => { const el = e.target.closest && e.target.closest('[data-input]'); if (el) { const fn = acts.get(el.dataset.input); if (fn) fn(el, e); } });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { tip.hide(); closeMenus(); return; }
      const chart = e.target.closest && e.target.closest('[data-step]');
      if (chart && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) { e.preventDefault(); stepTip(chart, (chart.dataset.i == null ? -1 : +chart.dataset.i) + (e.key === 'ArrowRight' ? 1 : -1)); return; }
      const item = e.target.closest && e.target.closest('.menu [role="menuitem"]');
      if (item && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) { e.preventDefault(); const all = $$('[role="menuitem"]', item.closest('.menu')), i = all.indexOf(item); all[(i + (e.key === 'ArrowDown' ? 1 : all.length - 1)) % all.length].focus(); }
    });
    document.addEventListener('mousemove', (e) => {
      const t = e.target.closest ? e.target : null; if (!t) return;
      const ln = t.closest('.linechart[data-line]');
      if (ln) { const c = charts.get(ln.dataset.line); if (!c) return; const r = ln.getBoundingClientRect(), n = c.series[0].values.length, i = Math.max(0, Math.min(n - 1, Math.round((e.clientX - r.left) / r.width * (n - 1)))), cl = $('.crossline', ln); cl.hidden = false; cl.style.left = (100 * i / Math.max(1, n - 1)) + '%'; const show = (s) => s.values[i] == null ? 'no data' : s.fmt(s.values[i]); tip.show(e.clientX, e.clientY, show(c.series[0]), (c.labels ? [c.labels[i]] : []).concat(c.series.map((s) => `${s.entity ? '[' + entities.slot(s.entity) + '] ' : ''}${s.name}: ${show(s)}`))); return; }
      const el = t.closest('[data-tip]');
      if (el) { const bar = el.closest('[data-step]'); if (bar && el.classList.contains('b')) { $$('.b', bar).forEach((c) => c.classList.toggle('bar-on', c === el)); bar.dataset.i = $$('.b', bar).indexOf(el); } tip.from(el, e.clientX, e.clientY); return; }
      const t0 = $('#tip'); if (t0 && !t0.hidden) tip.hide();
    });
    document.addEventListener('focusin', (e) => { const el = e.target.closest && e.target.closest('[data-tip]'); if (el && !el.closest('[data-step]')) tip.from(el); });
    document.addEventListener('focusout', () => tip.hide());
  };

  const api = { $, $$, esc, fmt, theme, skin, entities, status, state, pill, tag, icon, kv, seg, tabs, table, sortRows, skeleton, skeletonBlock, progress, blank, gauge, alloc, sharebar, bars, lanes, line, spark, timing, tip, toast, dialog, review, ask, on, router, request, store };
  window.Kit = api;
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
