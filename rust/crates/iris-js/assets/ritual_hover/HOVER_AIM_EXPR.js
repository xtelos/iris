(function(sel, idx){
  __INVISIBLE__
  __PRELUDE__
  /*@iris:probePoints*/
  var reg = window[KEY], rec = reg && reg[sel], aim = rec && rec.aims[idx];
  if (!aim) return JSON.stringify({err: 'no-plan'});
  var el = aim.el;
  if (!irisDom.connected(el)) return JSON.stringify({err: 'detached'});
  var members = aim.members.map(function (k) { return rec.hidden[k]; });
  var out = {pre_hidden: members.every(function (m) { return irisDom.connected(m) && invisible(m); })};
  // The mouse has to land ON the target (or inside it): a point under a sticky header
  // or a modal backdrop hovers that instead, and the target's :hover never applies.
  function lands(hit) {
    for (var a = hit; a; a = up(a)) if (a === aim.el) return true;
    if (irisDom.rootNode(el) !== document) for (var b = el; b; b = up(b)) if (b === hit) return true;
    return false;
  }
  function point() {
    if (lineBoxed(el)) {
      // A wrapped target is aimed at a point inside one of its line boxes (largest first); the
      // centre of its bounding box is the paragraph between the lines.
      var cs = irisProbePoints(el).cands;
      for (var j = 0; j < cs.length; j++) {
        var lh = document.elementFromPoint(cs[j][0], cs[j][1]);
        if (lh && lands(lh)) return {x: cs[j][0], y: cs[j][1]};
      }
      return null;
    }
    var r = irisDom.rect(el), de = document.documentElement;
    var x0 = Math.max(r.left, 0), y0 = Math.max(r.top, 0);
    var x1 = Math.min(r.right, de.clientWidth - 1), y1 = Math.min(r.bottom, de.clientHeight - 1);
    var w = x1 - x0, hgt = y1 - y0;
    if (w < 1 || hgt < 1) return null;
    var fr = [[.5, .5], [.25, .25], [.75, .25], [.25, .75], [.75, .75]];
    for (var i = 0; i < fr.length; i++) {
      var x = x0 + w * fr[i][0], y = y0 + hgt * fr[i][1];
      var hit = document.elementFromPoint(x, y);
      if (hit && lands(hit)) return {x: x, y: y};
    }
    return null;
  }
  var p = point();
  if (!p) {
    if (!reg.saved) {
      var saved = {x: window.scrollX, y: window.scrollY, list: []};
      for (var a = flat(el); a; a = flat(a)) {
        if (irisDom.scrollHeight(a) > irisDom.clientHeight(a) || irisDom.scrollWidth(a) > irisDom.clientWidth(a)) {
          saved.list.push([a, irisDom.scrollLeft(a), irisDom.scrollTop(a)]);
        }
      }
      reg.saved = saved;
    }
    out.scrolled = true;
    irisDom.scrollInto(el, {block: 'center', inline: 'center', behavior: 'instant'});
    p = point();
  }
  if (!p) { out.err = 'no-aim'; return JSON.stringify(out); }
  out.x = p.x; out.y = p.y;
  return JSON.stringify(out);
})(__SELECTOR__, __INDEX__)