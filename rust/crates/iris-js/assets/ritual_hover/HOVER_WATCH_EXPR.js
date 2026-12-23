(function(sel, idx, want){
  __INVISIBLE__
  __PRELUDE__
  return new Promise(function (resolve) {
    var reg = window[KEY], rec = reg && reg[sel], aim = rec && rec.aims[idx];
    if (!aim) return resolve(JSON.stringify({ok: false, err: 'no-plan'}));
    var members = aim.members.map(function (k) { return rec.hidden[k]; });
    function ms(list) {
      var m = 0;
      String(list).split(',').forEach(function (t) {
        var v = parseFloat(t);
        if (isNaN(v)) return;
        v = /ms\s*$/.test(t) ? v : v * 1000;
        if (v > m) m = v;
      });
      return m;
    }
    function span(el) {
      var cs = getComputedStyle(el);
      return Math.max(ms(cs.transitionDuration) + ms(cs.transitionDelay),
                      ms(cs.animationDuration) + ms(cs.animationDelay));
    }
    // The longest transition or animation on a watched element or anything between it
    // and the hover target: a panel can grow through an ancestor's `max-height`.
    var longest = 0;
    members.concat([aim.el]).forEach(function (m) {
      var n = 0;
      for (var a = m; a && n < 12; a = up(a), n++) {
        longest = Math.max(longest, span(a));
        if (a === aim.el) break;
      }
    });
    var budget = Math.min(1000, Math.max(150, longest + 100));
    var t0 = performance.now();
    function done() {
      return members.every(function (m) {
        var visible = irisDom.connected(m) && !invisible(m);
        return want === 'visible' ? visible : !visible;
      });
    }
    function tick() {
      var spent = Math.round(performance.now() - t0);
      if (done()) return resolve(JSON.stringify({ok: true, ms: spent, budget: budget}));
      if (spent >= budget) return resolve(JSON.stringify({ok: false, ms: spent, budget: budget}));
      setTimeout(tick, 16);
    }
    // Two frames first, since the hover state is applied on one, and never rAF alone:
    // a throttled page would never resolve.
    var started = false, frames = 0;
    function go() { if (!started) { started = true; tick(); } }
    function frame() { if (++frames >= 2) go(); else requestAnimationFrame(frame); }
    requestAnimationFrame(frame);
    setTimeout(go, 60);
  });
})(__SELECTOR__, __INDEX__, __WANT__)