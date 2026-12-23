
(function () {
  const s = window.__iris;
  s.live = {marks: [], marks_capped: false, busy: [], busy_capped: false, busy_since: null, busy_over: null,
            produced: 0, cap_bytes: null, capped: null, capped_at: null};
  s.liveMark = function (kind, on, tag) {
    if (s.t0 === undefined) { return; }
    const L = s.live;
    if (L.marks.length >= 1024) { L.marks_capped = true; return; }
    L.marks.push([kind, on ? 1 : 0, performance.now() - s.t0, tag === undefined ? null : tag]);
  };
  s.busy = function (on) {
    if (s.t0 === undefined) { return; }
    const L = s.live, now = performance.now() - s.t0;
    if (on) { if (L.busy_since === null) { L.busy_since = now; } return; }
    if (L.busy_since === null) { return; }
    const since = L.busy_since;
    L.busy_since = null;
    if (now - since < %(min_ms)d) { return; }
    if (L.busy.length >= %(max)d) {
      // PAST THE BOUND THE STRETCH IS STILL NOT IDLE (S5 review, F4): it is not banked one by one, but ONE coarse span runs from the
      // first stretch past the bound to the last, and the host lists it as an `overflow` gap (never `idle`, never trimmed).
      L.busy_capped = true;
      if (L.busy_over === null) { L.busy_over = [since, now]; } else { L.busy_over[1] = now; }
      return;
    }
    L.busy.push([since, now]);
  };
  // THE CAPS INSIDE THE COMPOSITOR (S5 review round, F3). The host reads the pipe only when a reader runs, and a single call (a 60 s
  // pause, a 120 s wait, a flow) can keep every reader away from this take for minutes, so a cap the host checks between calls lets
  // the film grow for the length of the call. The compositor is a page of its own with its own timers, so it enforces both caps
  // ITSELF: `liveCap(bytes, ms)` arms a byte cap (every chunk MediaRecorder hands out is counted, `produced`) and a wall cap (a timer,
  // in ms from now). At either one the recorder is PAUSED (it hands out nothing more; the finish still stops it as it always does),
  // the film's end is frozen at that moment (`wall_end`, read by `_STOP`), and every later `push` answers `c:<cause>:<bytes>` so the
  // host learns the cap from the answers it already consumes. A byte cap is checked per chunk, so the film runs over by one fragment.
  const L = s.live;
  const prior = s.rec.ondataavailable;
  s.rec.ondataavailable = function (e) {
    prior.call(this, e);
    L.produced += e.data.size;
    if (L.cap_bytes !== null && L.produced >= L.cap_bytes) { s.liveCapNow('spool-cap'); }
  };
  s.liveCapNow = function (why) {
    if (L.capped !== null) { return; }
    L.capped = why;
    L.capped_at = performance.now() - s.t0;
    s.wall_end = L.capped_at;
    try { if (s.rec.state === 'recording') { s.rec.pause(); } } catch (e) { /* the finish still stops it */ }
  };
  s.liveCap = function (bytes, wallMs) {
    if (typeof bytes === 'number' && bytes > 0) { L.cap_bytes = bytes; }
    if (typeof wallMs === 'number' && isFinite(wallMs)) { setTimeout(function () { s.liveCapNow('wall-cap'); }, Math.max(0, wallMs)); }
    return 'ok';
  };
  const push0 = s.push;
  s.push = function () {
    push0.apply(this, arguments);
    return L.capped === null ? 'p:' + L.produced : 'c:' + L.capped + ':' + L.produced;
  };
  return 'ok';
})()
