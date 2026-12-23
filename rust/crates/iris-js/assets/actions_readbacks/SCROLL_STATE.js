
function(){
  var el = this, container = null, hops = 0;
  while (el && el !== document.body && el !== document.documentElement && hops++ < 200) {
    var st = getComputedStyle(el);
    var scrollable = /auto|scroll|overlay/.test(st.overflowY + st.overflow);
    if (scrollable && el.scrollHeight > el.clientHeight + 1) { container = el; break; }
    // RETARGETED THROUGH A SHADOW BOUNDARY, the same move actions.py already
    // makes for hit tests. `parentElement` is null at a shadow root, so a walk
    // that stops there never leaves the component: measured on the real binary,
    // a scrolling pane containing a shadow host scrolled 600px and iris read
    // container_y null on both sides and reported `unverified:effect` over a
    // wheel that worked. Under stop_on_failure that aborts a replay, so a wheel
    // step in a recorded state flow turns a healthy app into after: failed.
    var root = el.getRootNode && el.getRootNode();
    el = el.parentElement || (root && root.host) || null;
  }
  var doc = document.scrollingElement || document.documentElement;
  return JSON.stringify({
    window_y: doc ? doc.scrollTop : 0,
    container_y: container ? container.scrollTop : null,
    container_tag: container ? (container.tagName || "").toLowerCase() : null
  });
}
