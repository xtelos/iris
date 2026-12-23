(function(){
  /*@iris:own*/
  /*@iris:describe*/
  /*@iris:walkRoots*/
  /*@iris:cssHidden*/
  /*@iris:deepFromPoint*/
  /*@iris:candidates*/
  /*@iris:probePoints*/
  /*@iris:clipBox*/
  var SEL = %s;
  var LIMIT = %d;
  // POINTS (P6-30 review round 2): a sweep run INSIDE A FRAME also reports, for every control it found
  // clear, the frame-viewport points at which the control itself was hit, so the caller can hit-test
  // the same places from the TOP document and see a cover the embedding page draws (a cookie banner),
  // which this frame's own `elementFromPoint` can never meet. Off for the page's own document: its
  // answer is byte for byte what it was.
  var POINTS = false;
  var startX = window.scrollX, startY = window.scrollY;
  var out = {occluded: [], scroll_clears: [], occluded_total: 0, scroll_clears_total: 0,
             below_fold: 0, controls: 0,
             tested: 0, hit_testable: 0, in_view: 0, not_interactive: 0, unmeasured: 0, unreached: 0,
             truncated: false, unread_scopes: 0};
  if(POINTS) out.points = [];

  // ACTIONS.PY'S PREDICATE, POINT FOR POINT. The candidate fractions, the
  // viewport clipping and the shadow retargeting are each here because a
  // measured false accusation put them in actions.py, and a second
  // implementation would have to earn all three again.
  //
  // THE PROBE POINTS ARE THE ELEMENT'S LINE BOXES (P6-36, `irisProbePoints`). An element with one
  // client rect gets exactly the candidates of its viewport-clipped box, as it always did; a link
  // wrapped over two lines gets the candidates of each line box, because the bounding box of a
  // wrapped link spans the paragraph between its lines and every probe on it read the `<p>`
  // ("covered by p", Node's assert.html) where nothing covered anything. The rule is unchanged:
  // covered means NO probe reached the element, so a cover over one line of a wrapped link leaves
  // the other clickable, as a cover over part of a one-line control always did.
  //
  // A POINT AT WHICH NO ELEMENT EXISTS IS NO PROBE (P7-32). `elementFromPoint` answers null outside the
  // viewport and in the scrollbar gutter, and `innerWidth` counts the gutter (15px on this binary), so a
  // control parked off the right edge with a sliver inside the gutter (usa.gov's back-to-top) had its
  // candidates in the gutter, every one of them null, and read "covered by something iris could not
  // name": nothing covers it, nothing of it is painted in the page. A null is skipped the way a point
  // outside the viewport is. A control with ANY point that reaches an element is judged exactly as
  // before, so a cover is never missed: a point on a cover is an element, and only a point on nothing
  // is skipped.
  //
  // A CONTROL NO POINT REACHED IS RE-PROBED WHERE IT CAN BE HIT, AND IF STILL NONE IT IS `unreached`, NEVER
  // A PASS (round 2). A few px of a control can be in the page with the rest under the scrollbar: the box
  // clipped to `innerWidth` is then mostly gutter, every candidate reads null, and the control was "not in
  // the viewport" although it is painted and hit-testable there (a 4px fixed link under a chat panel read
  // `pass`). So the box is clipped again to the layout viewport WITHOUT the gutter
  // (`documentElement.clientWidth/Height`) and probed again, here and nowhere else (`irisProbePoints` is
  // shared with `actions.py`). Whatever those points answer is judged like any other. A control the re-probe
  // cannot reach either has nothing in the page to hit and nothing iris can say about a cover, which is NOT
  // a pass: `unreached` (a subset of `unmeasured`) reaches the verdict as `unverified:unmeasured`.
  function reprobe(el){
    var root = (document.compatMode === 'BackCompat' && document.body) ? document.body : document.documentElement;
    var cw = root.clientWidth, ch = root.clientHeight;
    var bb = irisDom.rect(el);
    var left = Math.max(bb.left, 0), right = Math.min(bb.right, cw);
    var top_ = Math.max(bb.top, 0), bottom = Math.min(bb.bottom, ch);
    // The bounding box only, NOT the line boxes `irisProbePoints` uses: this is the last resort for a
    // control whose every ordinary point was in the gutter. A wrapped link inside a container parked
    // under the scrollbar is not measured by its line boxes here; its worst case is the old false
    // accusation (covered by its paragraph), never a pass, because a pass needs a real hit on the control.
    return (right > left && bottom > top_) ? irisCandidates(left, right, top_, bottom) : [];
  }
  function probe(cands, el){
    var firstTop = null, hit = false, pts = [], reached = 0;
    for(var i = 0; i < cands.length && (!hit || POINTS); i++){
      var x = cands[i][0], y = cands[i][1];
      if(x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) continue;
      var top = irisDeepFromPoint(x, y);
      if(!top) continue;
      reached++;
      if(firstTop === null) firstTop = top;
      if(top === el || irisDom.contains(el, top)){
        hit = true;
        if(POINTS) pts.push([Math.round(x * 10) / 10, Math.round(y * 10) / 10]);
      }
    }
    return {reached: reached, hit: hit, firstTop: firstTop, pts: pts};
  }
  function hits(el){
    var pp = irisProbePoints(el);
    if(!pp.inView) return {in_viewport: false};
    var got = probe(pp.cands, el);
    if(!got.reached) got = probe(reprobe(el), el);
    if(!got.reached) return {in_viewport: false, unreached: true};
    return {in_viewport: true, hit: got.hit, top: irisDescribe(got.firstTop), topEl: got.firstTop, pts: got.pts};
  }

  // WHAT THE COVER IS (P7-49, B5). A control under an OPEN MODAL is the commonest occlusion on a real
  // app and the reason used to read like a defect. The cover is classed from the page's own markup
  // and ONLY into a closed vocabulary (the Python side drops anything else): 'modal' for a top-layer
  // `:modal` dialog (showModal) or aria-modal="true" on the cover or an ancestor (a closed shadow
  // root is climbed through its host), 'overlay' for a position:fixed element that fills 90 percent of the
  // viewport (a scrim, which is usually a modal's backdrop but is not declared one), and '' for
  // anything else (a cookie banner, a sticky header, a chat panel, an absolutely positioned layer).
  //
  // `role=dialog` ALONE IS NOT A MODAL (review round 1, MED-2): the OneTrust and Cookiebot banners
  // and every chat widget ship role=dialog without aria-modal, and calling them modal told the
  // caller a real defect was part of the app. Only `:modal` and aria-modal="true" declare one.
  //
  // THE COVERED CONTROL MUST BE OUTSIDE THE ELEMENT THAT EARNS THE CLASS (MED-1). The walk climbs
  // from the cover, and an ancestor that also holds the control is the control's own dialog or app
  // shell, never what is covering it: a layer inside a showModal dialog that covers the dialog's own
  // Submit, or the suite's COVERED defect inside a fixed full-viewport app shell, stays unclassed.
  function holds(a, b){
    for(var x = b, d = 0; x && d < 200; d++){
      if(x === a) return true;
      var up = irisDom.parentEl(x);
      if(!up){ var rt = irisDom.rootNode(x), rh = rt && irisDom.host(rt); up = rh ? rh : null; }
      x = up;
    }
    return false;
  }
  function coverKind(n, covered){
    var overlay = '';
    for(var e = n, d = 0; e && irisDom.type(e) === 1 && d < 40; d++){
      if(!holds(e, covered)){
        try { if(irisDom.matches(e, ':modal')) return 'modal'; } catch(_m) {}
        if(irisDom.attr(e, 'aria-modal') === 'true') return 'modal';
        if(!overlay && getComputedStyle(e).position === 'fixed'){
          var fr = irisDom.rect(e);
          if(fr.width >= innerWidth * 0.9 && fr.height >= innerHeight * 0.9) overlay = 'overlay';
        }
      }
      var up = irisDom.parentEl(e);
      if(!up){ var rt = irisDom.rootNode(e), rh = rt && irisDom.host(rt); up = rh ? rh : null; }
      e = up;
    }
    return overlay;
  }

  // DOES THE CONTROL'S OWN CLIP LEAVE AT MOST ONE SQUARE PIXEL PAINTED? (P7-32). Two declarations,
  // each read only where the browser applies it and only where iris can compute the painted box:
  //   - the legacy `clip: rect(top, right, bottom, left)`, which applies to an ABSOLUTELY or FIXED
  //     positioned element only (on a static one the browser ignores it and the whole control is
  //     painted, so reading the declaration alone would exempt a covered link). Every side must be a
  //     plain length: `auto` is no clip on that side, and a unit iris does not read is not provably
  //     empty.
  //   - `clip-path: inset(...)`, through `irisInsetBox` (the same reduction `irisClipBox` uses): the
  //     shape's own area. A polygon, circle, path or url() is not reduced, and neither is an inset with
  //     a negative value, so none of them is ever "empty" here.
  // Under a rotation, skew or perspective the box is not axis aligned and nothing is claimed. The
  // area is taken in CSS pixels of painted area as the layout viewport measures them (the clip's own
  // pixels times the element's transform scale; the device pixel ratio does not enter), so a magnified
  // one-pixel clip is not mistaken for nothing. The limit, 1.0, is pinned at 0.99 / 1.0 / 1.01. A clip an ANCESTOR applies is NOT this:
  // that is a collapsed menu or a carousel, which iris cannot tell from a defect (P6-26), and it is
  // still found.
  function ownPaintEmpty(el, r){
    var cs = getComputedStyle(el);
    var legacy = (cs.position === 'absolute' || cs.position === 'fixed') && cs.clip && cs.clip !== 'auto';
    var cp = cs.clipPath, hasCp = !!(cp && cp !== 'none');
    if(!legacy && !hasCp) return false;
    if(irisRotated(el)) return false;
    var ow = irisDom.offsetWidth(el), oh = irisDom.offsetHeight(el);
    var sx = ow > 0 ? r.width / ow : 1, sy = oh > 0 ? r.height / oh : 1;
    if(legacy){
      // Chrome serialises the computed value as `rect(1px, 1px, 1px, 1px)`; anything else is not claimed.
      var cl = cs.clip;
      var body = (cl.indexOf('rect(') === 0 && cl.charAt(cl.length - 1) === ')') ? cl.slice(5, -1).split(',') : [];
      if(body.length === 4){
        var v = [], ok = true;
        for(var q = 0; q < 4; q++){
          var t = body[q].trim();
          if(!/^-?[0-9.]+(px)?$/.test(t)){ ok = false; break; }
          v.push(parseFloat(t));
        }
        if(ok){
          var cw = (v[1] - v[3]) * sx, ch = (v[2] - v[0]) * sy;
          if(cw <= 0 || ch <= 0 || cw * ch <= 1) return true;
        }
      }
    }
    if(hasCp){
      // THE SHAPE'S OWN AREA, not the shape met with the border box (round 2): a NEGATIVE inset paints
      // outside the box (a clickable child out there is painted), so only a shape that is provably at most
      // one square pixel IN TOTAL, anywhere, counts. A negative inset is never reduced here at all: it is
      // judged exactly as it was before the exemption existed.
      var ib = /-/.test(cp) ? null : irisInsetBox(cp, r, sx, sy);
      if(ib){
        var iw = ib[2] - ib[0], ih = ib[3] - ib[1];
        if(iw <= 0 || ih <= 0 || iw * ih <= 1) return true;
      }
    }
    return false;
  }

  function collect(root, into){
    irisWalkRoots(root, function(r){
      var found = irisDom.qsa(r, SEL);
      for(var i = 0; i < found.length; i++) into.push(found[i]);
    }, function(el){
      var tag = irisDom.tag(el);
      if(tag === 'IFRAME' || tag === 'FRAME') out.unread_scopes++;
    });
  }

  var controls = [];
  collect(document, controls);
  out.controls = controls.length;
  // PHASE ONE, THE FILTERS: which controls are hit-testable at all. Cheap, and nothing in it depends
  // on the scroll position, so it can run to the end of the page whatever the cap is.
  var eligible = [], viewed = [];
  for(var i = 0; i < controls.length; i++){
    var el = controls[i];
    // NOT VISIBLE IS NOT OCCLUDED. Something `display: none` is not a control a
    // person could not click; it is not a control on this page at all, and
    // `actions.py` refuses it at a different precondition with a different
    // sentence.
    if(irisCssHidden(el)) continue;
    var r = irisDom.rect(el);
    if(r.width * r.height <= 1) continue;
    // NOTHING PAINTED IS NOT COVERED (P7-32). The line above skips a BOX of one square pixel or less (the
    // 1x1 sr-only checkbox); the idiom more often keeps a real box and clips it away: `clip: rect(1px,
    // 1px, 1px, 1px)` (apple.com's carousel dots, every skip link) or a `clip-path` that leaves nothing.
    // The page declared that nothing of the control is painted, the way `visibility: hidden` does, so
    // there is nothing to cover and nobody to blame a cover on. ONLY a clip declared on the control
    // ITSELF that provably leaves at most one square pixel counts (see `ownPaintEmpty`).
    if(ownPaintEmpty(el, r)) continue;
    // NOT INTERACTIVE IS NOT OCCLUDED, and dropping `actions.py`'s `enabled`
    // precondition made this module accuse the commonest control on the web.
    // The idiomatic way to style a disabled control is `pointer-events: none`,
    // which makes `elementFromPoint` return whatever is BEHIND it, so the sweep
    // reported the control as covered by its own parent. Measured through the
    // real CLI on a Bootstrap-shaped `.btn:disabled{pointer-events:none}`:
    // `fail:occluded`, exit 1, "button#dead covered by div.actions", on a page
    // whose only feature was one disabled button. A fade-in dropdown left in
    // the DOM as `opacity:0; pointer-events:none` is the same shape and named
    // `html` as the interceptor, which is the tell that nothing is covering it.
    //
    // `actions.py` never meets this because its preconditions are ORDERED and
    // `enabled` returns before `hit-testable` is ever reached. A page-wide
    // sweep has no such order, so it has to ask.
    var st = getComputedStyle(el);
    if(st.pointerEvents === 'none'
       || irisDom.matches(el, ':disabled')
       || irisDom.attr(el, 'aria-disabled') === 'true'){
      out.not_interactive++;
      continue;
    }
    eligible.push(el);
    // IN VIEW MEANS PAINTED IN THE VIEWPORT, not "its rect overlaps it" (P6-33): 6,000 links
    // in a 150px `overflow:auto` box have unclipped rects that overlap the viewport (1,302 counted),
    // so they spent the viewport-first budget and a visible covered link after the box went
    // untested. The rect is met with every clipper `irisClipBox` finds; a clip it cannot reduce to a
    // box leaves the unclipped answer (counted in view, as it always was).
    var seen = r.right > 0 && r.bottom > 0 && r.left < innerWidth && r.top < innerHeight;
    if(seen){
      var cb = irisClipBox(el, [r.left, r.top, r.right, r.bottom]);
      if(!cb.box) seen = false;
      else if(!cb.unknown){
        seen = cb.box[2] > 0 && cb.box[3] > 0 && cb.box[0] < innerWidth && cb.box[1] < innerHeight
               && cb.box[2] > cb.box[0] && cb.box[3] > cb.box[1];
      }
    }
    viewed.push(seen);
    if(seen) out.in_view++;
  }
  out.hit_testable = eligible.length;

  // THE CAP IS ON WHAT IS HIT-TESTED, AFTER THE FILTERS. It used to sit at the
  // top of the loop, counting every selector match in document order, so a
  // page with SCAN_LIMIT+ controls nobody can see (a hidden mega menu, an
  // off-canvas drawer) spent the whole cap on them and the covered control
  // after them was never tested: a clean read (the images arm's cap-before-
  // split, phase 6 T-01, on its symmetric door). Excluded controls are cheap
  // and are not the cost the cap bounds.
  //
  // WHICH CONTROLS THE CAP KEEPS (P6-33). Under the cap, all of them, in document order, exactly as
  // before. Over it, the controls IN THE VIEWPORT first (what the capture shows, and where a fixed
  // overlay can be seen), then the rest in document order, and the kept ones are still tested in
  // document order so the findings list reads the way it always has. A document-order cap spent
  // the whole budget on the top of the page: 800 controls below the fold ahead of 400 in view read
  // a covered one in view as clean.
  var take = [];
  if(eligible.length > LIMIT){
    out.truncated = true;
    var left = LIMIT, q;
    for(q = 0; q < eligible.length && left > 0; q++){
      if(viewed[q]){ take[q] = true; left--; }
    }
    for(q = 0; q < eligible.length && left > 0; q++){
      if(!take[q]){ take[q] = true; left--; }
    }
  }
  var suspect = [];
  for(var j = 0; j < eligible.length; j++){
    if(out.truncated && !take[j]) continue;
    var el = eligible[j];
    out.tested++;
    var got = hits(el);
    // OUT OF THE VIEWPORT IS UN-MEASURABILITY, NOT INTERCEPTION. `actions.py`
    // says so in its own docstring: `elementFromPoint` returns null outside the
    // viewport, and conflating that with a cover would report an interceptor
    // that does not exist for a control that is merely below the fold. Those
    // are scrolled to and tested, exactly like a suspect.
    if(POINTS && got.in_viewport && got.hit) out.points.push([irisDescribe(el), got.pts]);
    if(!got.in_viewport || !got.hit){
      // EVERY SCROLLABLE ANCESTOR'S POSITION, not just the window's.
      // `scrollIntoView` scrolls all of them, and restoring only
      // `window.scrollTo` left a carousel or an `overflow:auto` panel wherever
      // the sweep had put it: measured, a container at scrollTop 1317 after a
      // reading that started it at 0.
      var saved = [];
      for(var a = irisDom.parentEl(el); a; a = irisDom.parentEl(a)){
        if(irisDom.scrollHeight(a) > irisDom.clientHeight(a) || irisDom.scrollWidth(a) > irisDom.clientWidth(a)){
          saved.push([a, irisDom.scrollTop(a), irisDom.scrollLeft(a)]);
        }
      }
      suspect.push([el, got.top, !!got.in_viewport, saved, got.topEl]);
    }
  }

  // THE SECOND PASS, and the reason the whole module is not a false accusation.
  // A control entirely under a sticky header at this scroll position is
  // perfectly clickable after a scroll, and phase 3 measured that blaming the
  // app for needing one is exactly the mistake the candidate list exists to
  // avoid. Only SUSPECTS pay for it.
  for(var k = 0; k < suspect.length; k++){
    var el2 = suspect[k][0], firstTop = suspect[k][1], wasVisible = suspect[k][2];
    var saved2 = suspect[k][3], firstTopEl = suspect[k][4];
    irisDom.scrollInto(el2, {block: 'center', inline: 'center', behavior: 'instant'});
    var again = hits(el2);
    var entry = {name: irisDescribe(el2), covered_by: again.top || firstTop,
                 text: (irisDom.text(el2) || '').trim().slice(0, 40),
                 cover: coverKind(again.topEl || firstTopEl, el2)};
    if(again.in_viewport && again.hit){
      // BELOW THE FOLD IS NOT COVERED, and reporting it as such asserts a cause
      // iris never checked. Measured across nine routes of one site: 128 of 275
      // controls came back through this branch, and almost all of them were
      // simply further down the page, never under anything. Only a control that
      // WAS in the viewport and was missed there has been covered by something.
      if(wasVisible) out.scroll_clears.push(entry);
      else out.below_fold++;
      if(POINTS) out.points.push([entry.name, again.pts]);
    }
    else if(again.in_viewport) out.occluded.push(entry);
    // COUNTED, not silently dropped, when it is still not in the viewport after
    // being scrolled to the middle of it. That is iris unable to measure, not a
    // control anybody is covering (it is the `unverified:offscreen` case
    // `actions.py` already names), but `tested` counted it and nothing said so:
    // three controls of which two were unmeasurable read identically to three
    // that were all reachable. Measured on an ordinary off-canvas drawer.
    else {
      out.unmeasured++;
      // WHEN THE POINTS WERE THE PROBLEM, NOT THE POSITION (round 2): the control IS in the viewport box and
      // every point of it, re-probed inside the layout viewport, answered nothing. Not a cover, and not a
      // pass either: `ritual.judge` reads this count.
      if(again.unreached) out.unreached++;
    }
    for(var m = 0; m < saved2.length; m++){
      irisDom.setScroll(saved2[m][0], saved2[m][1], saved2[m][2]);
    }
  }
  // `behavior: 'instant'`, and its absence was not cosmetic. Two-argument
  // `scrollTo` uses `behavior: auto`, which HONOURS a page's
  // `html{scroll-behavior:smooth}` and therefore ANIMATES, so the reading
  // returned with the page still where the sweep had left it: measured, scrollY
  // 13302 after a read that began at 0. Everything that looks at the page
  // afterwards then looks at the wrong part of it.
  window.scrollTo({left: startX, top: startY, behavior: 'instant'});
  out.occluded_total = out.occluded.length;
  out.scroll_clears_total = out.scroll_clears.length;
  out.occluded = out.occluded.slice(0, %d);
  out.scroll_clears = out.scroll_clears.slice(0, %d);
  return JSON.stringify(out);
})()