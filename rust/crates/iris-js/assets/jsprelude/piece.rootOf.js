
  /*@iris:own*/
  function irisRootOf(el){
    var r = irisDom.shadow(el);
    if (r) return r;
    // `Array.isArray`, not a bare truthiness test (P6-13 review): in the world `window` still answers
    // a NAMED element (`<div id=irisClosedList>`, `<form id=irisClosedList>`), so a name the probe
    // did not declare can be a page-chosen node; only the array iris hands in is ever read as roots.
    if (typeof irisClosedList === 'undefined' || !Array.isArray(irisClosedList)
        || !irisClosedList.length) return null;
    var m = irisRootOf.map;
    if (!m) {
      m = irisRootOf.map = new Map();
      for (var i = 0; i < irisClosedList.length; i++) {
        var host = null;
        try { host = irisClosedList[i].host; } catch (e) {}
        if (host) m.set(host, irisClosedList[i]);
      }
    }
    return m.get(el) || null;
  }
