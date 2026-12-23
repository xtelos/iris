(function(){
  /*@iris:walkRoots*/
  var LIMIT = __LIMIT__, keep = [], seen = 0, over = false, root = document.scrollingElement;
  irisWalkRoots(document, null, function(el){
    if (++seen > LIMIT) { over = true; return false; }
    if (el === root) return;
    if (el.scrollHeight > el.clientHeight || el.scrollWidth > el.clientWidth)
      keep.push([el, el.scrollTop, el.scrollLeft]);
  });
  window.__irisScrollKeep = {x: window.scrollX, y: window.scrollY, list: keep};
  return JSON.stringify({kept: keep.length, over: over});
})()