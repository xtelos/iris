(function(){ /*iris-keyboard-end*/
  /*@iris:rootOf*/
  var s = window.__irisKbd;
  try { delete window.__irisKbd; } catch (e) { window.__irisKbd = undefined; }
  if (!s) return JSON.stringify({ok: false});
  if (s.anchor) { try { s.anchor.remove(); } catch (e) {} }
  function deep(){
    var a = document.activeElement;
    for (var g = 0; a && g < 64; g++) { var r = irisRootOf(a); if (r && r.activeElement) a = r.activeElement; else break; }
    return a;
  }
  var a = deep();
  if (a && a !== document.body && a !== document.documentElement && a !== s.prev) { try { a.blur(); } catch (e) {} }
  if (s.prev && s.prev.isConnected) { try { s.prev.focus({preventScroll: true}); } catch (e) {} }
  var now = deep();
  var ok = s.prev ? now === s.prev : (!now || now === document.body || now === document.documentElement);
  return JSON.stringify({ok: ok, anchor_gone: !s.anchor || !s.anchor.isConnected});
})()