
  /*@iris:own*/
  /*@iris:candidates*/
  function irisProbePoints(el){
    function clip(l, t, r, b){
      var left = Math.max(l, 0), right = Math.min(r, innerWidth);
      var top_ = Math.max(t, 0), bottom = Math.min(b, innerHeight);
      return (right > left && bottom > top_) ? [left, right, top_, bottom] : null;
    }
    var bb = irisDom.rect(el);
    var whole = clip(bb.x, bb.y, bb.x + bb.width, bb.y + bb.height);
    var rects = irisDom.rects(el), frags = [], withArea = 0, i;
    if (rects.length > 1) {
      for (i = 0; i < rects.length; i++) {
        var q = rects[i];
        if (q.width * q.height <= 1) continue;
        withArea++;
        var c = clip(q.x, q.y, q.x + q.width, q.y + q.height);
        if (c) frags.push({area: q.width * q.height, c: c, i: i});
      }
    }
    if (!withArea) {
      return {inView: !!whole, cands: whole ? irisCandidates(whole[0], whole[1], whole[2], whole[3]) : []};
    }
    frags.sort(function(a, b){ return b.area - a.area || a.i - b.i; });
    var cands = [];
    frags.forEach(function(f){
      cands = cands.concat(irisCandidates(f.c[0], f.c[1], f.c[2], f.c[3]));
    });
    if (frags.length && whole) cands = cands.concat(irisCandidates(whole[0], whole[1], whole[2], whole[3]));
    return {inView: frags.length > 0, cands: cands};
  }
