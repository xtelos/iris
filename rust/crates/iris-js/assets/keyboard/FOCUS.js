(function(){ /*iris-keyboard-focus*/
  /*@iris:rootOf*/
  var s = window.__irisKbd;
  if (!s) return JSON.stringify({gone: true});
  var localName = Object.getOwnPropertyDescriptor(Element.prototype, 'localName').get;
  var a = document.activeElement;
  for (var g = 0; a && g < 64; g++) { var r = irisRootOf(a); if (r && r.activeElement) a = r.activeElement; else break; }
  var hf = document.hasFocus();
  if (!a || a === document.body || a === document.documentElement) return JSON.stringify({i: -1, frame: null, hf: hf});
  if (a === s.anchor) return JSON.stringify({i: -3, frame: null, hf: hf});
  var tag = localName.call(a), frame = null;
  if (tag === 'iframe' || tag === 'frame') {
    var cd = null;
    try { cd = a.contentDocument; } catch (e) {}
    frame = cd ? 'same' : 'cross';
  } else if (tag === 'object' || tag === 'embed') frame = 'cross';
  var i = s.idx.get(a);
  if (i === undefined) { i = s.cands.length; s.cands.push(a); s.idx.set(a, i); }
  return JSON.stringify({i: i, frame: frame, hf: hf});
})()