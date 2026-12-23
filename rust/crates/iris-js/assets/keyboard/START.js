(function(){ /*iris-keyboard-start*/
  /*@iris:walkRoots*/
  var s = window.__irisKbd;
  if (!s) return JSON.stringify({ok: false});
  var top = __TOP__;
  var localName = Object.getOwnPropertyDescriptor(Element.prototype, 'localName').get;
  var a = document.activeElement;
  for (var g = 0; a && g < 64; g++) { var r = irisRootOf(a); if (r && r.activeElement) a = r.activeElement; else break; }
  var real = !!a && a !== document.body && a !== document.documentElement;
  var tag = real ? localName.call(a) : '';
  var isFrame = tag === 'iframe' || tag === 'frame';
  s.prev = real && !isFrame ? a : null;
  if (s.prev) { try { s.prev.blur(); } catch (e) {} }
  if (top) {
    var sp = document.createElement('span');
    sp.tabIndex = 1;
    var host = document.body || document.documentElement;
    // Behind an open MODAL dialog the body is inert and cannot take focus: the start is the dialog's own.
    var matches = Element.prototype.matches;
    irisWalkRoots(document.documentElement, null, function(d){
      if (localName.call(d) === 'dialog' && matches.call(d, ':modal')) host = d;
      return true;
    });
    host.insertBefore(sp, host.firstChild);
    s.anchor = sp;
    try { sp.focus({preventScroll: true}); } catch (e) {}
  }
  return JSON.stringify({ok: true, had: !!s.prev});
})()