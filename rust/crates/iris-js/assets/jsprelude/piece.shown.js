
  /*@iris:own*/
  /*@iris:flatParent*/
  /*@iris:slotFallback*/
  function irisShown(el) {
    if (!el) return false;
    if (irisFallbackHidden(el)) return false;
    var cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.visibility === 'collapse') return false;
    if (cs.contentVisibility === 'hidden') return false;
    if (cs.display !== 'contents' && irisDom.vis(el) === false) return false;
    if (cs.display !== 'contents'
        && irisDom.vis(el, {contentVisibilityAuto: true}) === false) {
      var r = irisDom.rect(el);
      var onScreen = r.bottom > 0 && r.right > 0
        && r.top < (innerHeight || 0) && r.left < (innerWidth || 0);
      if (!onScreen) return false;
    }
    var box = el, display = cs.display;
    while (box && display === 'contents') {
      box = irisFlatParent(box);
      if (box) display = getComputedStyle(box).display;
    }
    return !!(box && irisDom.rects(box).length);
  }
