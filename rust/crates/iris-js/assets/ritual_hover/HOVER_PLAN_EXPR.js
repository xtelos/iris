(function(sels){
  __INVISIBLE__
  __BARE__
  __PRELUDE__
  /*@iris:probePoints*/
  // Split a selector list on its top-level commas only: `:is(a, b):hover .c` is one.
  function splitTop(s) {
    var out = [], depth = 0, cur = '', quote = null;
    for (var i = 0; i < s.length; i++) {
      var c = s[i];
      if (quote) { cur += c; if (c === '\\') cur += s[++i] || ''; else if (c === quote) quote = null; continue; }
      if (c === '"' || c === "'") { quote = c; cur += c; continue; }
      if (c === '(' || c === '[') depth++; else if (c === ')' || c === ']') depth--;
      if (c === ',' && depth === 0) { out.push(cur); cur = ''; } else cur += c;
    }
    out.push(cur);
    return out;
  }
  // Where a part's `:hover` compound ENDS (its trailing `:not(...)`, `:is(...)` and all), and
  // whether the `:hover` sits inside a `:has(...)`, which a mouse move cannot be aimed into.
  function scanHover(part, h) {
    var depth = 0, quote = null, names = [], end = part.length, has = false;
    for (var i = 0; i < part.length; i++) {
      var c = part[i];
      if (quote) { if (c === '\\') i++; else if (c === quote) quote = null; continue; }
      if (c === '"' || c === "'") { quote = c; continue; }
      if (i === h) has = names.indexOf('has') !== -1;
      if (c === '(') {
        var m = /:([a-zA-Z-]+)$/.exec(part.slice(0, i));
        names.push(m ? m[1].toLowerCase() : ''); depth++;
      } else if (c === '[') { names.push('['); depth++; }
      else if (c === ')' || c === ']') { names.pop(); depth--; }
      else if (i > h && depth === 0 && /[\s>+~]/.test(c)) { end = i; break; }
    }
    return {end: end, has: has};
  }
  // Nothing under it renders (a closed mobile menu, a modal, a hidden tab): no mouse can be
  // on it or on anything inside it.
  function dead(c) {
    for (var a = c; a; a = up(a)) if (getComputedStyle(a).display === 'none') return true;
    return false;
  }
  // A descendant of a box-less element that a mouse could land on. One that cannot be tested
  // from here (outside the viewport) or a subtree too big to walk counts as reachable: a
  // doubt keeps the selector unverifiable, never a pass.
  function reachable(c) {
    var ds = irisDom.qsa(c, '*');
    if (ds.length > 300) return true;
    var de = document.documentElement;
    for (var i = 0; i < ds.length; i++) {
      var d = ds[i];
      if (blocked(d)) continue;
      if (lineBoxed(d)) {
        // A wrapped link inside a `display: contents` wrapper: probe each line box, never the
        // bounding box, whose centre is the paragraph between the lines (a tooltip a real mouse
        // reveals was read as hiding nothing, which judge reads as a pass).
        var pp = irisProbePoints(d);
        if (!pp.inView) return true;
        for (var ci = 0; ci < pp.cands.length; ci++) {
          var cx = pp.cands[ci][0], cy = pp.cands[ci][1];
          if (cx < 0 || cy < 0 || cx >= de.clientWidth || cy >= de.clientHeight) continue;
          var chit = document.elementFromPoint(cx, cy);
          if (chit && irisDom.contains(c, chit)) return true;
        }
        continue;
      }
      var r = irisDom.rect(d), x = r.left + r.width / 2, y = r.top + r.height / 2;
      if (x < 0 || y < 0 || x >= de.clientWidth || y >= de.clientHeight) return true;
      var hit = document.elementFromPoint(x, y);
      if (hit && irisDom.contains(c, hit)) return true;
    }
    return false;
  }
  // Can this element carry a hover a mouse could cause? 'ok': it has something to put the
  // mouse on. 'unrel': it has none of its own but something inside it can be hovered
  // (`display: contents`), which iris cannot aim at. 'inert': nothing can hover it, so a
  // `:hover` rule on it cannot be what hides anything.
  // `own` is the element the rule styles ITSELF (`a:hover{...}` and an `a` that is hidden):
  // that one must be hoverable (no `visibility:hidden`, not clipped, not off the corner), or
  // the rule cannot be what reveals it. A carrier of something ELSE (`.m:hover .d`) only needs
  // a box: a box iris then cannot land a mouse on is a reveal it could not try, never a pass.
  function carrierState(c, own) {
    if (own ? hoverable(c) : box(c)) return 'ok';
    if (dead(c)) return 'inert';
    return reachable(c) ? 'unrel' : 'inert';
  }
  // The element that CARRIES :hover for a hidden one: itself or an ancestor, and only for a
  // `+` or `~` rule a preceding sibling of it or of an ancestor. An element, or 'unrel'
  // (iris cannot aim at it), or 'inert' (nothing can hover it, so this rule is not what
  // hides the element).
  function relate(el, target, sibling) {
    var cands = [], a, s, i, seen = 'inert';
    try {
      for (a = el; a; a = up(a)) if (irisDom.matches(a, target)) cands.push(a);
      if (sibling) for (a = el; a; a = up(a)) {
        for (s = irisDom.prevSib(a); s; s = irisDom.prevSib(s)) {
          if (irisDom.matches(s, target)) cands.push(s);
        }
      }
    } catch (e) { return 'unrel'; }
    if (!cands.length) return 'unrel';
    for (i = 0; i < cands.length; i++) {
      var st = carrierState(cands[i]);
      if (st === 'ok') return cands[i];
      if (st === 'unrel') seen = 'unrel';
    }
    return seen;
  }
  var reg = {}, res = {};
  window[KEY] = reg;
  for (var si = 0; si < sels.length; si++) {
    var sel = sels[si], parts = splitTop(sel), hidden = [], rel = [], seenEls = new Set();
    var r = {hidden: 0, related: 0, unrelated: 0, nested: 0, aims: 0, total_aims: 0, parts: 0, done: 0};
    for (var pi = 0; pi < parts.length; pi++) {
      var part = parts[pi], h = part.indexOf(':hover');
      if (h === -1) continue;
      r.parts++;
      var bare = bareOf(part), scan = scanHover(part, h);
      // A ::before/::after tooltip has no element to watch: it stays unverifiable.
      if (/::?(before|after)\b/.test(bare)) { r.pseudo = true; r.done++; continue; }
      // The element that carries the `:hover`: the compound it sits in, with the `:hover`
      // taken out, a lone one (`:hover .tip`, `.list > :hover`) standing for ANY element and
      // a `:is(:hover, .x)` for any element the rest of its compound names.
      var target = bareOf(part.slice(0, scan.end)), rest = part.slice(scan.end);
      var els;
      try { els = document.querySelectorAll(bare); } catch (e) { r.error = true; r.done++; continue; }
      r.done++;
      var sibling = /^\s*[+~]/.test(rest), self = !rest.trim();
      for (var j = 0; j < els.length; j++) {
        var el = els[j];
        if (seenEls.has(el) || !invisible(el)) continue;
        // A part that ENDS in its `:hover` styles the hovered element itself, so the element
        // is its own carrier; otherwise it is found from the element up (or back, for `+`/`~`).
        var st = self ? carrierState(el, true) : relate(el, target, sibling);
        if (st === 'ok') st = el;
        // Nothing can hover it: the rule is not what hides it (a link in a closed menu under
        // `a:hover`), so it is not content this hover gates.
        if (st === 'inert') continue;
        seenEls.add(el);
        // A `:hover` inside a `:has()` has no point to aim at (the mouse must land on a
        // descendant, which the aim does not look for): counted, never verified.
        if (scan.has) { r.nested++; continue; }
        hidden.push(el);
        rel.push(st === 'unrel' ? null : st);
      }
    }
    var aims = [], targets = new Map();
    for (var k = 0; k < hidden.length; k++) {
      if (!rel[k]) { r.unrelated++; continue; }
      r.related++;
      var ai = targets.get(rel[k]);
      if (ai === undefined) { aims.push({el: rel[k], members: []}); ai = aims.length - 1; targets.set(rel[k], ai); }
      aims[ai].members.push(k);
    }
    r.hidden = hidden.length;
    // Every aim is registered: how many are VISITED is decided in Python, which knows the
    // shoot's whole budget, and the page only reports how many there are.
    r.total_aims = aims.length;
    r.aims = aims.length;
    r.unexamined = r.parts - r.done;
    reg[sel] = {hidden: hidden, aims: aims};
    res[sel] = r;
  }
  return JSON.stringify(res);
})(__SELECTORS__)