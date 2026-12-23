
  /*@iris:own*/
  /*@iris:flatParent*/
  var irisClipMemo = new Map();
  function irisRotated(n){
    for (var a = n, d = 0; a && d < 1024; a = irisFlatParent(a), d++) {
      var cs = getComputedStyle(a);
      if (cs.rotate && cs.rotate !== 'none') return true;
      if (cs.perspective && cs.perspective !== 'none') return true;
      var t = cs.transform;
      if (t && t !== 'none') {
        var m;
        try { m = new DOMMatrixReadOnly(t); } catch (e) { return true; }
        if (!m.is2D || Math.abs(m.b) > 1e-6 || Math.abs(m.c) > 1e-6) return true;
      }
    }
    return false;
  }
  function irisInsetBox(cp, r, sx, sy){
    var m = /^inset\(([^)]*)\)$/.exec(cp);
    if (!m) return null;
    var parts = m[1].split(/\bround\b/)[0].trim().split(/\s+/), v = [];
    if (parts.length < 1 || parts.length > 4) return null;
    for (var i = 0; i < parts.length; i++) {
      var q = /^(-?[0-9.]+)(px|\x25)?$/.exec(parts[i]);
      if (!q || (!q[2] && parseFloat(q[1]) !== 0)) return null;
      v.push({n: parseFloat(q[1]), pct: q[2] === '\x25'});
    }
    var top = v[0], right = v[1] || top, bottom = v[2] || top, left = v[3] || right;
    var w = r.width, h = r.height;
    return [r.left + (left.pct ? left.n / 100 * w : left.n * sx),
            r.top + (top.pct ? top.n / 100 * h : top.n * sy),
            r.right - (right.pct ? right.n / 100 * w : right.n * sx),
            r.bottom - (bottom.pct ? bottom.n / 100 * h : bottom.n * sy)];
  }
  function irisClipInfo(n){
    var m = irisClipMemo.get(n);
    if (m) return m;
    var cs = getComputedStyle(n), d = cs.display;
    var svg = irisDom.ns(n) === 'http://www.w3.org/2000/svg';
    m = {skip: d === 'contents', pos: cs.position, clips: false, box: null, unknown: null,
         cp: null,
         block: !!((cs.transform && cs.transform !== 'none') || (cs.filter && cs.filter !== 'none')
                   || (cs.perspective && cs.perspective !== 'none')
                   || /paint|layout|strict|content/.test(cs.contain || '')
                   || /transform|filter|perspective/.test(cs.willChange || ''))};
    irisClipMemo.set(n, m);
    if (m.skip) return m;
    var ox = cs.overflowX !== 'visible', oy = cs.overflowY !== 'visible';
    var cont = /paint|strict|content/.test(cs.contain || '');
    var cp = cs.clipPath;
    var hasCp = !!(cp && cp !== 'none');
    var legacy = !!(cs.clip && cs.clip !== 'auto' && (cs.position === 'absolute' || cs.position === 'fixed'));
    var geometry = ox || oy || cont || hasCp;
    var r = geometry ? irisDom.rect(n) : null;
    var ow = irisDom.offsetWidth(n), oh = irisDom.offsetHeight(n);
    var sx = ow > 0 && r ? r.width / ow : 1, sy = oh > 0 && r ? r.height / oh : 1;
    if (hasCp || legacy) {
      if (legacy || irisRotated(n)) m.cp = {unknown: legacy ? 'clip' : 'rotated'};
      else {
        var ib = irisInsetBox(cp, r, sx, sy);
        m.cp = ib ? {box: ib} : {unknown: 'clip-path'};
      }
    }
    if (ox || oy || cont) {
      var applies = svg ? (irisDom.local(n) === 'svg' || irisDom.local(n) === 'foreignObject')
                        : (d !== 'inline' && !/^table-(row|column|header|footer)/.test(d));
      if (svg && (ox || oy) && !applies) m.unknown = 'svg';
      else if (svg && irisDom.local(n) === 'svg' && n.ownerSVGElement) m.unknown = 'svg';
      else if (applies) {
        if (irisRotated(n)) m.unknown = 'rotated';
        else {
          var l, t, rr, bb;
          if (svg) { l = r.left; t = r.top; rr = r.right; bb = r.bottom; }
          else {
            l = r.left + irisDom.clientLeft(n) * sx; t = r.top + irisDom.clientTop(n) * sy;
            rr = l + irisDom.clientWidth(n) * sx; bb = t + irisDom.clientHeight(n) * sy;
          }
          var cx = ox || cont, cy = oy || cont;
          m.clips = true;
          m.box = [cx ? l : -Infinity, cy ? t : -Infinity, cx ? rr : Infinity, cy ? bb : Infinity];
        }
      }
    }
    return m;
  }
  function irisMeet(a, b){
    var l = Math.max(a[0], b[0]), t = Math.max(a[1], b[1]);
    var r = Math.min(a[2], b[2]), bt = Math.min(a[3], b[3]);
    return (r > l && bt > t) ? [l, t, r, bt] : null;
  }
  function irisTopLayer(n){
    // The prototype's `matches`, for the reason `irisShows` gives: a form's named control shadows
    // `n.matches`, and the catch below would read that as "not in the top layer".
    try {
      var m = Element.prototype.matches;
      return m.call(n, ':modal') || m.call(n, ':popover-open');
    } catch (e) { return false; }
  }
  // THE PART OF A BOX THAT MUST SURVIVE for `by` (below) not to name an ancestor: under this, the box is
  // "clipped" (P6-26 took P7-04's 0.98, so a sub-pixel border overlap names nobody).
  var irisClipSurvives = 0.98;
  function irisClipBox(el, rect, ownBoxOnly){
    var box = rect.slice(), unknown = null, pos = null, by = null;
    var a0 = (rect[2] - rect[0]) * (rect[3] - rect[1]);
    for (var n = el, first = true, d = 0; n && d < 1024; n = irisFlatParent(n), first = false, d++) {
      if (n === document.body || n === document.documentElement) continue;
      var m = irisClipInfo(n);
      if (m.skip) continue;
      var inChain = true;
      if (first) pos = m.pos;
      else {
        if (pos === 'fixed') inChain = m.block;
        else if (pos === 'absolute') inChain = m.pos !== 'static' || m.block;
        if (inChain) pos = m.pos;
      }
      if (m.cp) {
        if (m.cp.unknown) unknown = unknown || m.cp.unknown;
        else box = irisMeet(box, m.cp.box);
      }
      // `ownBoxOnly` (P7-34): `rect` IS the element's own box, which its own overflow does not clip (it
      // clips the element's CONTENT), so the first step skips the element's overflow and keeps its
      // clip-path. A text range passes nothing: the text is the element's content.
      var selfBox = ownBoxOnly && first;
      if (inChain && m.unknown && !selfBox) unknown = unknown || m.unknown;
      if (inChain && m.clips && box && !selfBox) box = irisMeet(box, m.box);
      if (!box) return {box: null, unknown: unknown, by: n};
      if (by === null && (box[2] - box[0]) * (box[3] - box[1]) < a0 * irisClipSurvives) by = n;
      // THE TOP LAYER (a modal dialog, an open popover) paints above every ancestor: its own
      // clip applied, nothing above it clips it, as `shows` already knows.
      if (irisTopLayer(n)) break;
    }
    return {box: box, unknown: unknown, by: by};
  }
