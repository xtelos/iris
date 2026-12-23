(function(){ /*iris-keyboard-gone*/
  var s = window.__irisKbd;
  if (!s) return JSON.stringify([]);
  var ids = __IDS__, out = [];
  for (var k = 0; k < ids.length; k++) { var el = s.cands[ids[k]]; if (!el || !el.isConnected || Element.prototype.matches.call(el, ':disabled')) out.push(ids[k]); }
  return JSON.stringify(out);
})()