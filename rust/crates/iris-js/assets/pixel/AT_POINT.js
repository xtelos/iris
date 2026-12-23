
(function (x, y) {
  /*@iris:describeNode*/
  /*@iris:deepFromPoint*/
  /*@iris:nodePath*/
  var vw = document.documentElement.clientWidth, vh = document.documentElement.clientHeight; /*@picture*/
  // NO SCALE IS READ HERE. `window.devicePixelRatio` is the PAGE's to redefine (a page claiming
  // 100 made 60,000 changed pixels read `still`, P6-09 T-12), so the scale a coordinate was
  // interpreted in is `effect.scale_of`, from the capture's own width and the window iris set.
  // `--at` is CSS pixels and a screenshot at `dpr=2` is twice that in both axes, so an agent
  // reading a coordinate off a 2x PNG and typing it in clicks somewhere else (P5-10).
  var out = {vw: vw, vh: vh, hit: null, tag: null, path: null, text: null, role: null,
             name: null, addressable: false, frame: false};
  if (!(x >= 0 && y >= 0 && x < vw && y < vh)) { return JSON.stringify(out); }
  // THROUGH THE SHADOW BOUNDARY, because a click travels there and a
  // description that stops at the host names a web component rather than the
  // control inside it. Bounded (irisDeepFromPoint): a pathological nesting must
  // not spin.
  var el = irisDeepFromPoint(x, y);
  if (!el) { return JSON.stringify(out); }
  var s = irisDescribeNode(el);
  out.hit = true;
  out.tag = s;
  // THE NODE'S IDENTITY, which `tag` is not: `tag` names the first class and a hover handler
  // that adds one changes it on the same node. The pre-press re-read and the receipt compare
  // this, so "the same node" survives a class change and a different node does not.
  out.path = irisNodePath(el);
  // A FRAME IS A SCOPE IRIS DID NOT CROSS, AND IT SAYS SO. The shadow walk above
  // pierces because "a description that stops at the host names a web component
  // rather than the control inside it", and that argument applies verbatim to a
  // frame, which is where a Pay button actually lives. iris does not read into
  // it (a cross-origin one it cannot, and guessing which is which by URL is the
  // mistake `observe` already paid for), so it reports the boundary rather than
  // implying the description is of what will be clicked.
  out.frame = (s.indexOf("iframe") === 0 || s.indexOf("frame") === 0);
  out.role = el.getAttribute && el.getAttribute("role");
  out.name = (el.getAttribute && (el.getAttribute("aria-label")
              || el.getAttribute("title"))) || null;
  // THE FIRST LINE ONLY, and escaped by the caller. Page text reaches a ledger
  // row here exactly as it reaches `observe`'s listing, and this repo has
  // already shipped a forged row once.
  out.text = (el.textContent || "").slice(0, 120);
  // Whether a locator could have named this, so the ledger can say the caller
  // did not need this door. NOT a refusal: a caller may have reasons.
  // NOT A BARE `[role]`. `role="presentation"` REMOVES a node from the tree, so
  // matching it said "a locator could have named this" about exactly the
  // population this door exists for: an SVG path with an onclick inside an
  // `<svg role=presentation>`, which is what a hash-routed archive wall is made of and
  // why `reach.py` exists at all. A landmark role is the same mistake one step
  // out: prose inside `<div role="main">` is not nameable by a locator either.
  out.addressable = !!(el.closest && el.closest(%(addressable)s));
  return JSON.stringify(out);
})(%(x)s, %(y)s)
