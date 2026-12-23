
  // The measurement of a node or a text range, cut by every ancestor that clips it (a fragment: the
  // caller composes `clipBox` before it).
  function irisMeasure(anchor, rects, ownBox) {
    var lines = 0, unknown = null, full = null, box = null, kept = [];
    function xywh(b) { return [b[0], b[1], b[2] - b[0], b[3] - b[1]]; }
    function join(a, b) {
      return a ? [Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.max(a[2], b[2]), Math.max(a[3], b[3])] : b;
    }
    var many = rects.length > %(lines)d;
    for (var i = 0; i < rects.length && i < %(lines)d; i++) {
      var r = rects[i];
      if (!(r.width > 0 && r.height > 0)) continue;
      var l = [r.left, r.top, r.right, r.bottom];
      lines++;
      full = join(full, l);
      var cb = irisClipBox(anchor, l, ownBox);
      if (cb.unknown) unknown = unknown || cb.unknown;
      if (!cb.box) continue;
      kept.push(cb.box);
      box = join(box, cb.box);
    }
    return {n: lines, many: many, full: full ? xywh(full) : null, box: box ? xywh(box) : null,
            rects: kept.slice(0, %(keep)d).map(xywh), unknown: unknown};
  }
