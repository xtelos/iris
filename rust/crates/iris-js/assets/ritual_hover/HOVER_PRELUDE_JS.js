
  var KEY = Symbol.for('iris.hover.visit');
  function up(a) { var rt; return irisDom.parentEl(a) || ((rt = irisDom.rootNode(a)) && irisDom.host(rt)) || null; }
  function box(a) { var r = irisDom.rect(a); return r.width > 0 && r.height > 0; }
  // The FLAT (composed) parent: a slotted node's scroller is its slot's ancestor in the
  // shadow root, which `parentElement` and `host` never reach.
  function flat(a) {
    var rt;
    return irisDom.slot(a) || irisDom.parentEl(a) || ((rt = irisDom.rootNode(a)) && irisDom.host(rt)) || null;
  }
  // An inline element wrapped over several lines (P6-36): more than one client rect with area.
  // Its bounding box spans the paragraph between the lines, so a point read off the box lands on
  // the paragraph and not on it. Only these are probed at their line boxes (`irisProbePoints`);
  // an element with one rect is read exactly as it always was.
  function lineBoxed(a) {
    var rs = irisDom.rects(a);
    if (rs.length < 2) return false;
    for (var i = 0; i < rs.length; i++) if (rs[i].width * rs[i].height > 1) return true;
    return false;
  }
