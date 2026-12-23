
function() {
  /*@iris:own*/
  /*@iris:flatParent*/
  /*@iris:flatWalk*/
  /*@iris:renderedText*/
  var RUN = 80, RUNS = 12, CHARS = 400, CLIMB = 6, SCAN = 3000, BIG = 1500;
  var ROWTAG = {li: 1, tr: 1, article: 1, option: 1};
  var ROWROLE = {row: 1, listitem: 1, option: 1, treeitem: 1, article: 1};
  var TIPCLASS = /(^|[\s_-])(tooltips?|tip|tippy|popper|popover)($|[\s_-])/i;
  // A clock and a relative time TICK and are not who the row is: those, and only those, fold.
  // Every other digit run is kept raw (INV-1001, #4821, order 12, $250.00 are identity).
  var UNIT = '(?:s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|w|weeks?|mo|months?|y|yrs?|years?)';
  var TICKS = [
    /\b\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:\s?[ap]\.?m\.?)?(?![\d:])/gi,
    new RegExp('\\b(?:\\d+|an?|one)\\s*' + UNIT + '\\.?\\s+ago\\b', 'gi'),
    new RegExp('\\bin\\s+(?:\\d+|an?|one)\\s*' + UNIT + '\\b', 'gi'),
    /\b(?:just now|a moment ago|moments? ago)\b/gi
  ];
  var args = arguments[0];
  var els = Array.prototype.slice.call(arguments, 1);
  var sink = {mask: true};
  // EVERY MEMBER OF A NODE THAT MAY BE A `<form>` IS READ THROUGH `irisDom` (C-10, 2026-12-03): a ROW's form holding a control named
  // `getAttribute` made `e.getAttribute` the control, this reader threw, the ref was UNFINGERPRINTED (which fails open, by design), and a stale
  // ref after the rows swapped was clicked on the wrong row (`acted`). See the `own` piece.

  function isRow(e) {
    return !!ROWTAG[irisDom.local(e)] || !!ROWROLE[irisDom.attr(e, 'role')];
  }
  function fold(s) {
    s = s.replace(/\s+/g, ' ').trim();
    for (var i = 0; i < TICKS.length; i++) s = s.replace(TICKS[i], '~t');
    return s.slice(0, RUN);
  }
  function key(e) {
    return [irisDom.local(e), irisDom.attr(e, 'role'), irisDom.attr(e, 'aria-label'),
            irisDom.attr(e, 'type'), irisDom.attr(e, 'value'),
            (irisDom.text(e) || '').trim().replace(/\s+/g, ' ').slice(0, 60)].join('|');
  }
  function walk(root, visit) { return irisFlatWalk(root, visit, SCAN); }
  // Is there another element like `el` (same tag, role, label, type, value and text) under `anc`?
  function twin(anc, el, k) {
    var found = false;
    walk(anc, function(e) {
      if (irisDom.type(e) !== 1) return;
      if (e !== el && irisDom.local(e) === irisDom.local(el) && key(e) === k) { found = true; return false; }
    });
    return found;
  }
  function size(anc) {
    var n = 0;
    walk(anc, function(e) { if (irisDom.type(e) === 1 && ++n > BIG) return false; });
    return n;
  }
  // The text a tooltip, popover or description brings up is the page talking, not who the row is.
  function describedBy(ctx, el) {
    var ids = {};
    function take(e) {
      var d = irisDom.attr(e, 'aria-describedby');
      if (d) d.split(/\s+/).forEach(function(i) { if (i) ids[i] = 1; });
    }
    take(el);
    walk(ctx, function(e) { if (irisDom.type(e) === 1) take(e); });
    return ids;
  }
  function apart(n, ids) {
    if (irisDom.attr(n, 'role') === 'tooltip' || irisDom.has(n, 'popover')
        || irisDom.has(n, 'data-tooltip')) return true;
    var c = irisDom.attr(n, 'class'), nid = irisDom.id(n);
    return !!((c && TIPCLASS.test(c)) || (nid && ids[nid]));
  }
  // What a form control holds, as one run. A credential contributes a PRESENCE MARKER and nothing
  // of its value; a button or hidden input paints no value of its own.
  function control(n) {
    var tag = irisDom.local(n);
    if (tag !== 'input' && tag !== 'textarea') return null;
    var ty = tag === 'input' ? String(n.type || 'text').toLowerCase() : 'textarea';
    if ({hidden: 1, button: 1, submit: 1, reset: 1, image: 1, file: 1}[ty]) return null;
    if (!irisShows(n)) return null;
    if (irisSecretField(n)) return '\u0001secret';
    if (ty === 'checkbox' || ty === 'radio') return ty + ':' + (n.checked ? 1 : 0);
    return 'value:' + String(n.value || '');
  }
  // The painted text and control values of `ctx` in document order, with the subtree of `el` and
  // every tooltip-like subtree left out, the first RUNS runs or CHARS characters.
  function around(ctx, el) {
    var out = [], chars = 0, ids = describedBy(ctx, el);
    function add(s) {
      s = fold(s);
      if (!s) return;
      out.push(s); chars += s.length;
    }
    walk(ctx, function(n) {
      if (out.length >= RUNS || chars >= CHARS) return false;
      if (n === el) return 'skip';
      var nt = irisDom.type(n);
      if (nt === 3) {
        irisRenderedText(n, false, sink).forEach(add);
        return;
      }
      if (nt !== 1) return;
      if (n !== ctx && apart(n, ids)) return 'skip';
      var c = control(n);
      if (c !== null) add(c);
    });
    return out;
  }
  function hash(s) {
    var h = 2166136261;
    for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
    return h.toString(16);
  }
  function one(el, hops, want) {
    if (!el || irisDom.type(el) !== 1) return null;
    var k = key(el), ctx = null, used = 0, row = false, path = [];
    for (var q = irisFlatParent(el); q && path.length < 5; q = irisFlatParent(q)) path.push(irisDom.local(q));
    if (hops === null || hops === undefined) {
      var cur = irisFlatParent(el), hop = 1;
      while (cur && cur !== document.body && cur !== document.documentElement && hop <= CLIMB) {
        if (isRow(cur)) { ctx = cur; used = hop; row = true; break; }
        if (twin(cur, el, k)) break;
        ctx = cur; used = hop;
        cur = irisFlatParent(cur); hop++;
      }
    } else if (hops > 0) {
      var c2 = el;
      for (var j = 0; j < hops && c2; j++) c2 = irisFlatParent(c2);
      if (c2) { ctx = c2; used = hops; row = isRow(c2); }
    }
    var digest = null, big = false;
    if (ctx && (want || row)) {
      if (size(ctx) > BIG) big = true;
      else digest = around(ctx, el).map(hash);
    }
    // The index among lookalikes inside the context (else among the parent's), on the flat tree.
    var root = ctx || irisFlatParent(el), idx = null, seen = 0;
    if (root) {
      walk(root, function(e) {
        if (irisDom.type(e) !== 1) return;
        if (e === el) { idx = seen; return false; }
        if (irisDom.local(e) === irisDom.local(el) && key(e) === k) seen++;
      });
    }
    return {p: path.join('>'), h: used, row: row, big: big,
            t: ctx ? irisDom.local(ctx) : null, d: digest, i: idx};
  }
  return JSON.stringify(els.map(function(e, n) { return one(e, args.hops[n], args.want[n]); }));
}
