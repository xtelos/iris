(function(kind){
  var seen = new Set();
  globalThis.irisHandlerSet = seen;
  var h = function(ev){
    var p = ev.composedPath();
    seen.add(p.length ? p[0] : ev.target);
  };
  globalThis.irisHandlerListener = h;
  window.addEventListener(kind, h, true);
  return 'armed';
})(%s)