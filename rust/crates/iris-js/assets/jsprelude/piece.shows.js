
  /*@iris:own*/
  /*@iris:flatParent*/
  /*@iris:slotFallback*/
  function irisShows(el){
    if (irisFallbackHidden(el)) return false;
    var flat = irisFlatParent;
    // THE PROTOTYPE'S `matches`, NOT `n.matches` (P6-13 review). A `<form>` answers its controls
    // by name before its own methods (`[LegacyOverrideBuiltIns]`), so a form holding
    // `<input name=matches>` threw here, the catch said "not in the top layer", and the clipper
    // above a painted popover form hid it. The world's `Element.prototype` is not the page's.
    var topLayer = function(n){
      try {
        var m = Element.prototype.matches;
        return m.call(n, ":modal") || m.call(n, ":popover-open");
      } catch(e) { return false; }
    };
    var makesBlock = function(c){
      return (c.transform && c.transform !== "none") || (c.filter && c.filter !== "none")
             || (c.perspective && c.perspective !== "none")
             || /paint|layout|strict|content/.test(c.contain || "")
             || /transform|filter|perspective/.test(c.willChange || "");
    };
    var cs = getComputedStyle(el);
    if (cs.visibility === "hidden" || cs.visibility === "collapse") return false;
    var box = el, bcs = cs;
    while (bcs.display === "contents") {
      box = flat(box);
      if (!box) return false;
      bcs = getComputedStyle(box);
    }
    if (irisDom.vis(box, {checkVisibilityCSS: false}) === false) return false;
    var r = irisDom.rect(box);
    if (!(r.width > 0 && r.height > 0)
        && !(bcs.overflow === "visible" && bcs.overflowX === "visible"
             && bcs.overflowY === "visible")) return false;
    if (box === el && parseFloat(cs.opacity) === 0) return false;
    if (topLayer(box)) return true;
    var pos = bcs.position;
    for (var n = flat(box); n; n = flat(n)) {
      var ncs = getComputedStyle(n);
      if (ncs.display === "contents") continue;
      if (parseFloat(ncs.opacity) === 0) return false;
      if (topLayer(n)) return true;
      if (n === document.body || n === document.documentElement) continue;
      var inChain = true;
      if (pos === "fixed") inChain = makesBlock(ncs);
      else if (pos === "absolute") inChain = ncs.position !== "static" || makesBlock(ncs);
      if (!inChain) continue;
      pos = ncs.position;
      if (ncs.overflow !== "visible" || ncs.overflowX !== "visible"
          || ncs.overflowY !== "visible") {
        var nr = irisDom.rect(n);
        if (!(nr.width > 0 && nr.height > 0)) return false;
      }
    }
    return true;
  }
