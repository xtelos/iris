(function(){
  /*@iris:own*/
  /*@iris:describe*/
  /*@iris:flatParent*/
  /*@iris:walkRoots*/
  // EVERY MEMBER OF A NODE THAT MAY BE A `<form>` IS READ THROUGH `irisDom` (C-10, T-13): a control named
  // `getBoundingClientRect` or `parentElement` makes `form.getBoundingClientRect` the control. That includes the
  // ROOT: an XHTML document whose root element is a `<form>` holding a control named `scrollWidth` read NaN for
  // the root's two widths, JSON null, and the page passed. `document` itself is not clobbered in the
  // isolated world (measured), so `document.documentElement` is the root. See the `own` piece.
  var de = document.documentElement;
  var body = document.body;
  var dw = irisDom.scrollWidth(de), dc = irisDom.clientWidth(de);
  var over = dw - dc;
  var out = {overflow: over, scroll_width: dw,
             client_width: dc, culprits: [], reachable: true,
             scanned: 0, truncated: false,
             // THE VERTICAL SCROLLBAR'S OWN WIDTH, so a caller can tell a
             // 15px overshoot that is entirely `width: 100vw` plus a classic
             // scrollbar from a 520px layout break. 0 on a platform with
             // overlay scrollbars, which is why the same page answers
             // differently on macOS and here.
             scrollbar_width: Math.max(0, window.innerWidth - dc)};
  if (over <= 0) return JSON.stringify(out);
  var docStyle = getComputedStyle(de);
  var bodyStyle = body ? getComputedStyle(body) : null;
  var clips = function(st){
    return st && (st.overflowX === 'hidden' || st.overflowX === 'clip');
  };
  out.reachable = !(clips(docStyle) || clips(bodyStyle));
  // THE WALK CROSSES OPEN SHADOW ROOTS (P6-07): a wide control inside a web component is a
  // culprit like any other, and without this it was never NAMED (the document's own scrollWidth
  // still counted it, so the reading said "could not name an element responsible").
  // A HARD CAP ON WHAT IS SCANNED, and it is a fix rather than a precaution.
  // The first version collected every element past the edge and then deduped
  // with a nested loop, which is O(N squared): measured on this binary at a
  // 390px viewport, 426 elements read in 0.001s, 7,326 in 0.36s and 20,206 in
  // 4.29s, and at 56,708 it blew through `evaluate`'s 15 second ceiling, left
  // the renderer still running the loop, and the NEXT call raised. A 700 row
  // data grid turned `pass` in 0.8s into `unverified: browser failed during
  // capture` in 33.3s. The OVERFLOW NUMBER IS NEVER CAPPED, because it comes
  // from the document and costs nothing; only the naming is.
  var LIMIT = %d;
  var all = [];
  irisWalkRoots(de, null, function(el){
    if (all.length >= LIMIT){ out.truncated = true; return false; }
    all.push(el);
  });
  var n = all.length;
  out.scanned = n;
  var found = [], rights = new Map();
  for (var i = 0; i < n; i++) {
    var el = all[i];
    var r = irisDom.rect(el);
    if (r.width === 0 || r.height === 0) continue;
    var right = Math.round(r.right + window.scrollX);
    if (right <= dc) continue;
    found.push(el);
    rights.set(el, right);
  }
  // THE OUTERMOST ELEMENT OF A CHAIN, walked UP rather than compared pairwise.
  // O(N x depth) instead of O(N squared), and it fixes a second bug in the same
  // line: the old comparison dropped the ANCESTOR when the rights tied, and an
  // offending block with a block child ties by construction, so
  // `&lt;div class=data-table style=width:1800px&gt;&lt;p&gt;...&lt;/p&gt;&lt;/div&gt;` named the
  // innocent `p`. The element carrying the CSS is the one a reader can act on.
  var kept = [];
  for (var j = 0; j < found.length; j++) {
    var e = found[j], shadowed = false;
    for (var a = irisFlatParent(e); a; a = irisFlatParent(a)) {
      if (rights.has(a) && rights.get(a) >= rights.get(e)) { shadowed = true; break; }
    }
    if (!shadowed) kept.push({name: irisDescribe(e), right: rights.get(e),
                              text: (irisDom.text(e) || '').trim().slice(0, 40)});
  }
  kept.sort(function(a, b){ return b.right - a.right; });
  out.culprits = kept.slice(0, %d);
  return JSON.stringify(out);
})()