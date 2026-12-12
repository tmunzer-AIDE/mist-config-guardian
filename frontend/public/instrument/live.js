/* live.js: one WebSocket per browser tab, shared by every live reading on the page.
   REST gives history and anything the person asks for explicitly; this socket pushes what changes.
   The wire format is in references/live.md. Load after kit.js. It exposes one global, Live.

   Live.connect({ url })                      open the socket (default: ws(s)://<host>/api/live)
   Live.sub(topic, params, fn)                fn(data, message) on the snapshot and on every update; returns unsubscribe
   Live.bind()                                wire [data-live="topic:path"] and [data-live-w="topic:path"] in the page
   Live.pause() / Live.resume()               freeze what is shown without dropping the connection
   Live.state                                 connecting | live | stale | paused | offline | signed-out */
(function () {
  'use strict';
  const LABEL = { connecting: 'Reconnecting', live: 'Live', stale: 'Stale', paused: 'Paused', offline: 'Offline', 'signed-out': 'Signed out' };
  const root = document.documentElement;
  const subs = new Map();          // id -> { id, topic, key, params, fns: Set, bound, cursor, data, held }
  let ws = null, opts = {}, state = 'offline', retry = 0, retryTimer = null, beat = null, lastMsg = 0, paused = false, seq = 0, wanted = false;

  const setState = (s) => {
    if (paused && s === 'live') s = 'paused';
    state = s; api.state = s; root.dataset.liveState = s;
    document.querySelectorAll('.livemark:not([data-fixed])').forEach((el) => { el.dataset.state = s; el.textContent = LABEL[s]; });
    document.dispatchEvent(new CustomEvent('live:state', { detail: s }));
  };
  const send = (m) => { if (ws && ws.readyState === 1) ws.send(JSON.stringify(m)); };
  /* JSON merge patch (RFC 7396): objects merge, null deletes, everything else replaces. */
  const merge = (base, patch) => {
    if (patch === null || typeof patch !== 'object' || Array.isArray(patch)) return patch;
    const out = base && typeof base === 'object' && !Array.isArray(base) ? Object.assign({}, base) : {};
    Object.keys(patch).forEach((k) => { if (patch[k] === null) delete out[k]; else out[k] = merge(out[k], patch[k]); });
    return out;
  };
  const deliver = (s, msg) => { if (paused) { s.held = msg; return; } s.held = null; s.fns.forEach((fn) => fn(s.data, msg)); if (s.bound) paint(s.topic); };
  const subscribe = (s, fresh) => { if (fresh) s.cursor = null; send({ op: 'sub', id: s.id, topic: s.topic, params: s.params, cursor: s.cursor }); };

  const onMessage = (ev) => {
    let m; try { m = JSON.parse(ev.data); } catch (e) { return; }
    lastMsg = Date.now(); if (state !== 'live' && state !== 'paused') setState('live');
    const s = subs.get(m.id);
    if (m.op === 'snap' && s) { s.data = m.data; s.cursor = m.seq; deliver(s, m); }
    else if (m.op === 'upd' && s) {
      if (s.cursor != null && m.seq <= s.cursor) return;                      // a replayed message: already applied
      if (s.cursor != null && m.seq > s.cursor + 1) { subscribe(s, true); return; } // a gap: ask for a fresh snapshot once
      s.data = merge(s.data, m.data); s.cursor = m.seq; deliver(s, m);
    } else if (m.op === 'err') {
      if (m.code === 'unauthorized') { signedOut(); return; }
      console.warn(`Live: ${m.code} on ${s ? s.topic : 'connection'}: ${m.message || ''}`);
      if (m.code === 'cursor_expired' && s) subscribe(s, true);
    }
  };
  const signedOut = () => { wanted = false; clearTimeout(retryTimer); if (ws) ws.close(); setState('signed-out'); document.dispatchEvent(new CustomEvent('kit:signed-out')); };
  const open = () => {
    clearTimeout(retryTimer);
    const WS = opts.WebSocket || window.WebSocket;
    try { ws = new WS(opts.url); } catch (e) { schedule(); return; }
    ws.onopen = () => { retry = 0; lastMsg = Date.now(); setState('live'); subs.forEach((s) => subscribe(s, false)); };
    ws.onmessage = onMessage;
    ws.onclose = (ev) => { ws = null; if (ev && ev.code === 4401) { signedOut(); return; } if (wanted) schedule(); else setState('offline'); };
    ws.onerror = () => { /* onclose follows and decides */ };
  };
  /* Exponential backoff with jitter, capped at 30 s, so a restarted server is not hit by every tab at once. */
  const schedule = () => { setState(navigator.onLine === false ? 'offline' : 'connecting'); const wait = Math.min(30000, 1000 * Math.pow(2, retry++)) * (0.5 + Math.random() * 0.5); retryTimer = setTimeout(open, wait); };
  const heartbeat = () => {
    if (!ws || ws.readyState !== 1) return;
    const quiet = Date.now() - lastMsg, limit = opts.staleAfter || 10000;
    if (quiet > limit * 2) { ws.close(); return; }          // silent for too long: reconnect
    if (quiet > limit && state === 'live') setState('stale');
    send({ op: 'ping' });
  };

  /* DOM bindings. data-live="topic:path.to.value" sets text; data-fmt names a Kit.fmt function or one in Live.formats.
     data-live-w="topic:path" sets a width in percent (0 to 100). */
  const pick = (data, path) => path.split('.').reduce((v, k) => (v == null ? v : v[k]), data);
  const format = (el, v) => { const f = el.dataset.fmt, fn = f && (api.formats[f] || (window.Kit && Kit.fmt[f])); return v == null ? '—' : fn ? fn(v) : String(v); };
  const paint = (topic) => {
    const s = find(topic, null); if (!s || s.data == null) return;
    document.querySelectorAll(`[data-live^="${topic}:"]`).forEach((el) => { const t = format(el, pick(s.data, el.dataset.live.slice(topic.length + 1))); if (el.textContent !== t) el.textContent = t; });
    document.querySelectorAll(`[data-live-w^="${topic}:"]`).forEach((el) => { const v = pick(s.data, el.dataset.liveW.slice(topic.length + 1)); if (v == null) return; const w = Math.max(0, Math.min(100, v)); el.style.width = w + '%'; const bar = el.closest('[role="progressbar"]'); if (bar) bar.setAttribute('aria-valuenow', Math.round(w)); });
  };
  /* Subscriptions are shared: bindings and any number of handlers on the same topic and params use one. */
  const keyOf = (topic, params) => topic + '|' + JSON.stringify(params || null);
  const find = (topic, params) => Array.from(subs.values()).find((s) => s.key === keyOf(topic, params));
  const ensure = (topic, params) => { let s = find(topic, params); if (!s) { const id = 't' + (++seq); s = { id, topic, key: keyOf(topic, params), params: params || null, fns: new Set(), bound: false, cursor: null, data: null, held: null }; subs.set(id, s); subscribe(s, true); } return s; };
  const drop = (s) => { if (!s.bound && !s.fns.size && subs.delete(s.id)) send({ op: 'unsub', id: s.id }); };
  const bind = () => {
    const topics = new Set();
    document.querySelectorAll('[data-live], [data-live-w]').forEach((el) => { const b = el.dataset.live || el.dataset.liveW, i = b.indexOf(':'); if (i > 0) topics.add(b.slice(0, i)); });
    subs.forEach((s) => { if (s.bound && !topics.has(s.topic)) { s.bound = false; drop(s); } });
    topics.forEach((t) => { const s = ensure(t, null); s.bound = true; paint(t); });
  };

  const api = {
    state, formats: {},
    connect(o = {}) {
      opts = Object.assign({ url: (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/api/live' }, o);
      wanted = true; setState('connecting'); open();
      clearInterval(beat); beat = setInterval(heartbeat, opts.pingEvery || 5000);
      window.addEventListener('online', () => { if (wanted && !ws) { retry = 0; open(); } });
      document.addEventListener('kit:render', bind);
      return api;
    },
    close() { wanted = false; clearInterval(beat); clearTimeout(retryTimer); if (ws) ws.close(); setState('offline'); },
    /* fn(data, message) runs on the snapshot and on every update. If the topic is already subscribed, fn gets the current data at once. */
    sub(topic, params, fn) { const s = ensure(topic, params); s.fns.add(fn); if (s.data != null && !paused) fn(s.data, { op: 'snap', id: s.id, seq: s.cursor, data: s.data }); return () => { s.fns.delete(fn); drop(s); }; },
    pause() { paused = true; if (state === 'live') setState('paused'); },
    resume() { paused = false; if (state === 'paused') setState('live'); subs.forEach((s) => { if (s.held) deliver(s, s.held); }); },
    get paused() { return paused; },
    bind,
    data(topic, params) { const s = find(topic, params); return s ? s.data : null; },
  };
  window.Live = api;
})();
