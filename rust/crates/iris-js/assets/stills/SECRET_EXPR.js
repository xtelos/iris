(function () {
/*@iris:walkRoots*/
/*@iris:shows*/
/*@iris:secretField*/
  var held = false, stopped = false, seen = 0;
  function scan(doc, depth) {
    irisWalkRoots(doc, null, function (el) {
      if (++seen > @@MAX@@) { stopped = true; return false; }
      var tag = el.localName, has = false;
      if (tag === 'input' || tag === 'textarea') {
        has = String(el.value == null ? '' : el.value).length > 0;
      } else {
        for (var c = el.firstChild; c; c = c.nextSibling)
          if (c.nodeType === 3 && c.data.trim()) { has = true; break; }
      }
      if (has && irisSecretField(el) && irisShows(el)) { held = true; return false; }
      if ((tag === 'iframe' || tag === 'frame') && depth < 3) {
        try {
          if (el.contentDocument) {
            scan(el.contentDocument, depth + 1);
            if (held || stopped) return false;
          }
        } catch (e) {}
      }
      return true;
    });
  }
  scan(document, 0);
  return JSON.stringify({held: held, stopped: stopped});
})()