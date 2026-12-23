
  var MIN_GAP = %(min_gap)d, IDLE_GAP = %(idle_gap)d, BACKOFF = %(backoff)d, HARD_STOP = %(hard_stop)d;
  var RAW_MAX = %(raw_max)d, NODES = %(nodes)d, TRIES = %(tries)d;
  var E = {v: V, groups: {}};

  function viewInfo() {
    return {vw: innerWidth, vh: innerHeight, sx: scrollX, sy: scrollY, dpr: devicePixelRatio};
  }
  // ONE LOOK at one mark: {vis, m, count, ambiguous, err}. `m` is the measurement `rect_of` would take.
  function look(mk) {
    try {
      if (mk.kind === 'node') {
        var el = mk.el;
        if (!el || !el.isConnected) return {vis: false, lost: 'detached'};
        var shown = irisShows(el);
        var meas = irisMeasure(el, [el.getBoundingClientRect()], true);
        return {vis: shown && meas.n > 0, m: meas, count: 1};
      }
      var want = mk.nth === null ? 2 : mk.nth + 1;
      var out = irisFindText(mk.needle, NODES, TRIES, want);
      if (out.empty) return {vis: false, lost: 'empty'};
      if (out.stopped) return {vis: false, lost: 'bound'};
      var count = out.m.length, at = mk.nth === null ? 0 : mk.nth;
      if (count <= at) return {vis: false, count: count};
      return {vis: true, m: out.m[at], count: count, ambiguous: mk.nth === null && count > 1,
              capped: !!out.capped};
    } catch (e) {
      return {vis: false, lost: 'threw'};
    }
  }
  function sig(m, vi) {
    var b = m && m.box ? m.box : [0, 0, 0, 0];
    return [Math.round(b[0] * 2), Math.round(b[1] * 2), Math.round(b[2] * 2), Math.round(b[3] * 2),
            Math.round(vi.sx), Math.round(vi.sy)].join(',');
  }
  function checkOne(g, mk, t) {
    if (mk.done || mk.lost) return;
    var r = look(mk);
    mk.checks++;
    if (r.lost) { mk.lost = r.lost; mk.t_lost = t; return; }
    if (!mk.seen) {
      if (!r.vis) { mk.t_absent = t; mk.count = r.count || 0; return; }
      var vi = viewInfo();
      mk.seen = true; mk.t_first = t; mk.m = r.m; mk.vi = vi; mk.count = r.count;
      mk.ambiguous = !!r.ambiguous; mk.at_install = g.installing;
      if (mk.track_ms > 0) { mk.last_sig = null; sample(mk, t, r.m, vi); }
      else mk.done = true;
      return;
    }
    if (mk.track_ms > 0) {
      if (t - mk.t_first > mk.track_ms) { mk.done = true; return; }
      if (r.vis) sample(mk, t, r.m, viewInfo());
    }
  }
  function sample(mk, t, m, vi) {
    var s = sig(m, vi);
    if (s === mk.last_sig) return;
    mk.last_sig = s;
    mk.raw++;
    if (mk.samples.length >= RAW_MAX) { mk.capped = true; mk.done = true; return; }
    var b = m && m.box ? m.box : null;
    if (b) mk.samples.push([t, b[0], b[1], b[2], b[3], vi.sx, vi.sy]);
  }
  function allDone(g) {
    for (var i = 0; i < g.marks.length; i++) if (!g.marks[i].done && !g.marks[i].lost) return false;
    return true;
  }
  function stop(g, why) {
    if (g.stopped) return;
    g.stopped = why; g.t_stop = performance.now();
    if (g.timer !== null) { clearTimeout(g.timer); g.timer = null; }
    if (g.mo) { try { g.mo.disconnect(); } catch (e) {} g.mo = null; }
  }
  function tick(g) {
    g.timer = null;
    if (g.stopped) return;
    var t0 = performance.now();
    if (t0 - g.t_install > HARD_STOP) { stop(g, 'window'); return; }
    g.dirty = false;
    for (var i = 0; i < g.marks.length; i++) checkOne(g, g.marks[i], t0);
    var cost = performance.now() - t0;
    g.cost = cost; g.cost_total += cost; if (cost > g.cost_max) g.cost_max = cost;
    g.ticks++;
    if (allDone(g)) { stop(g, 'done'); return; }
    arm(g);
  }
  function arm(g) {
    if (g.stopped) return;
    var gap = Math.max(g.dirty ? MIN_GAP : IDLE_GAP, BACKOFF * g.cost);
    var due = performance.now() + gap;
    if (g.timer !== null) {
      if (due >= g.due) return;
      clearTimeout(g.timer);
    }
    g.due = due;
    g.timer = setTimeout(function () { tick(g); }, gap);
  }
  function newMark(spec) {
    return {name: spec.name, kind: spec.kind, needle: spec.needle === undefined ? null : spec.needle,
            nth: spec.nth === undefined ? null : spec.nth, el: null,
            track_ms: spec.track ? spec.track * 1000 : 0,
            seen: false, t_first: null, t_absent: null, at_install: false, m: null, vi: null,
            count: 0, ambiguous: false, checks: 0, lost: null, t_lost: null, done: false,
            samples: [], raw: 0, capped: false, last_sig: null};
  }
  E.start = function (id, specs) {
    for (var k in E.groups) stop(E.groups[k], 'replaced');
    E.groups = {};
    var g = {id: id, marks: [], t_install: performance.now(), stopped: null, timer: null, due: 0,
             dirty: true, cost: 0, cost_total: 0, cost_max: 0, ticks: 0, mo: null, installing: true,
             t_stop: null};
    E.groups[id] = g;
    for (var i = 0; i < specs.length; i++) {
      var mk = newMark(specs[i]);
      g.marks.push(mk);
      if (mk.kind === 'text') checkOne(g, mk, performance.now());
    }
    try {
      g.mo = new MutationObserver(function () { g.dirty = true; arm(g); });
      g.mo.observe(document, {subtree: true, childList: true, characterData: true, attributes: true});
    } catch (e) { g.mo = null; }
    return {origin: performance.timeOrigin, now: performance.now()};
  };
  // A located node is handed in by `callFunctionOn` (`this`), one call each, after `start`.
  E.addNode = function (id, name, el) {
    var g = E.groups[id];
    if (!g) return {ok: false};
    for (var i = 0; i < g.marks.length; i++) {
      if (g.marks[i].name === name && g.marks[i].kind === 'node') {
        g.marks[i].el = el;
        checkOne(g, g.marks[i], performance.now());
        return {ok: true};
      }
    }
    return {ok: false};
  };
  // A failed install ends the observer it started: nothing else would read or stop it.
  E.abort = function (id) {
    var g = E.groups[id];
    if (g) { stop(g, 'aborted'); delete E.groups[id]; }
    return {ok: !!g};
  };
  E.arm = function (id) {
    var g = E.groups[id];
    if (!g) return {ok: false};
    g.installing = false;
    var out = {ok: true, origin: performance.timeOrigin, now: performance.now(),
               seen: g.marks.map(function (m) { return m.seen; })};
    if (allDone(g)) stop(g, 'done'); else arm(g);
    return out;
  };
  E.read = function (id) {
    var g = E.groups[id];
    if (!g) return null;
    var t = performance.now();
    // THE LAST LOOK: a mark the timer had not yet seen is looked for once more, so `not-seen` is a
    // statement about the moment of the read and not about the last tick.
    for (var i = 0; i < g.marks.length; i++) {
      var mk = g.marks[i];
      if (mk.lost) continue;
      if (!mk.seen) checkOne(g, mk, t);
    }
    var vi = viewInfo();
    var marks = g.marks.map(function (mk) {
      var end = null;
      if (mk.seen && !mk.lost) {
        var r = look(mk);
        if (r.vis) end = {m: r.m, vi: vi, count: r.count};
      }
      return {name: mk.name, seen: mk.seen, lost: mk.lost, t_lost: mk.t_lost, done: mk.done, t_first: mk.t_first, t_absent: mk.t_absent,
              at_install: mk.at_install, m: mk.m, vi: mk.vi, end: end, count: mk.count,
              ambiguous: mk.ambiguous, checks: mk.checks, samples: mk.samples, raw: mk.raw,
              capped: mk.capped, track_ms: mk.track_ms};
    });
    var frames = 0;
    try { frames = window.frames.length; } catch (e) {}
    var out = {origin: performance.timeOrigin, now: performance.now(), t_install: g.t_install,
               marks: marks, ticks: g.ticks, cost_total: g.cost_total, cost_max: g.cost_max,
               stopped: g.stopped, stopped_at: g.t_stop, frames: frames};
    stop(g, 'read');
    delete E.groups[id];
    return out;
  };
  window.__irisMarks = E;
  return E;
})()
