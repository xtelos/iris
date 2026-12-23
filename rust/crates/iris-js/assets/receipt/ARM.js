
function(name, nonce, types, expect, near){
  /*@iris:describeNode*/
  /*@iris:deepFromPoint*/
  /*@iris:nodePath*/
  var el = (this && this.nodeType === 1) ? this : null;
  var w = (el && el.ownerDocument && el.ownerDocument.defaultView) || window;
  var send = w[name];
  if (typeof send !== "function") return JSON.stringify({armed: false});
  // THE PAGE MUST NOT BE ABLE TO CALL THIS. The reference is kept in this closure and the name
  // is taken off `window` (a binding is a configurable, enumerable property, and removeBinding
  // leaves it there).
  try { delete w[name]; } catch (e) {}
  // Is `inner` the element or inside it, climbing OUT of shadow roots (`host`) the way the
  // event path does. `el.contains` stops at a shadow boundary.
  var within = function(inner, outer){
    for (var n = inner; n; n = n.parentNode || n.host) if (n === outer) return true;
    return false;
  };
  // The element-scrollers the target sits in, and where each was. A wheel over a list whose
  // rows are the refs lands on a sibling row, and the list is what scrolled. The document's
  // own scroller is NOT one: every path ends in it, so it would excuse a cover.
  var scrollers = [];
  if (el && near) {
    var doc = el.ownerDocument;
    for (var s = el.parentNode || el.host; s; s = s.parentNode || s.host) {
      if (s.nodeType !== 1 || s === doc.documentElement || s === doc.body) continue;
      var cs = w.getComputedStyle(s);
      var ry = /auto|scroll|overlay/.test(cs.overflowY) && s.scrollHeight > s.clientHeight;
      var rx = /auto|scroll|overlay/.test(cs.overflowX) && s.scrollWidth > s.clientWidth;
      if (ry || rx) scrollers.push({n: s, top: s.scrollTop, left: s.scrollLeft});
    }
  }
  var isExpected = function(p){
    return p === expect || p.indexOf(expect + ">") === 0;
  };
  var sent = 0, hs = [];
  types.forEach(function(t){
    var h = function(ev){
      if (!ev.isTrusted || sent >= %d) return;
      sent++;
      var path = ev.composedPath ? ev.composedPath() : [];
      var first = path.length ? path[0] : ev.target;
      // WHAT SITS OVER THE POINT AT THE MOMENT OF DELIVERY, for a press. The event's own
      // target is fixed before `pointerdown` handlers run, so a cover mounted by a
      // `pointerdown` (or an earlier `mousedown`) capture handler that ran BEFORE this listener
      // is invisible to the path: measured, `mousedown` reaches the button while the `mouseup`
      // and the click go to the cover. This is also the one signal the page's own report cannot
      // supply: it is read here, in the same task as the press.
      var top = null;
      if (t !== "wheel" && t !== "mousemove" && typeof ev.clientX === "number")
        top = irisDeepFromPoint(ev.clientX, ev.clientY);
      var hit, by = first;
      if (el) {
        hit = path.length ? path.indexOf(el) >= 0
                          : (ev.target === el || el.contains(ev.target));
        // A WHEEL IS JUDGED ON ITS CONTAINER TOO. Measured: chrome scrolls and THEN dispatches,
        // so over a pane the very first `wheel` already targets what is under the cursor after
        // the scroll, which is the pane's content and no longer the control. Its composed
        // ancestors are the same pane scrolling as asked, and so is a scroller the target sits
        // in that has actually moved (the list whose rows are the refs); only an unrelated
        // node is a miss.
        if (!hit && near) {
          hit = within(el, first);
          for (var i = 0; i < scrollers.length && !hit; i++) {
            var sc = scrollers[i];
            if (path.indexOf(sc.n) >= 0 && (sc.n.scrollTop !== sc.top || sc.n.scrollLeft !== sc.left))
              hit = true;
          }
        }
        if (hit && top && !within(top, el)) { hit = false; by = top; }
      } else {
        hit = isExpected(irisNodePath(first));
        if (hit && top && !isExpected(irisNodePath(top))) { hit = false; by = top; }
      }
      var named;
      try { named = encodeURIComponent(irisDescribeNode(by) || ""); } catch (e) { named = "?"; }
      // CONCATENATED, never JSON.stringify: a page that wrapped it would read the nonce.
      send(nonce + "|" + t + "|" + (hit ? "1" : "0") + "|" + named);
    };
    w.addEventListener(t, h, true);
    hs.push([t, h]);
  });
  Object.defineProperty(w, Symbol.for(name), {configurable: true, value: function(){
    hs.forEach(function(p){ w.removeEventListener(p[0], p[1], true); });
  }});
  return JSON.stringify({armed: true});
}
