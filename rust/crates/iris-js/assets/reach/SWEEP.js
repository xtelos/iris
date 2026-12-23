(function(){
  /*@iris:own*/
  /*@iris:describe*/
  /*@iris:walkRoots*/
  /*@iris:cssHidden*/
  var ADDRESSABLE = %s;
  var OWNS = %s;
  var ROLES = {};
  %s.split(' ').forEach(function(r){ ROLES[r] = 1; });
  var out = {clickable: [], n_clickable: 0, wrapped: 0, nested: 0,
             cursor_only: 0, handler: 0, examined: 0, truncated: false,
             unread_scopes: 0};
  var counted = (typeof Set === 'function') ? new Set() : null;
  // THE ELEMENTS THE PAGE GAVE A CLICK HANDLER PROPERTY (P6-13), handed in by `_handlers`. This sweep
  // runs in iris's isolated world, where `el.onclick` is always null: a handler the page set (the
  // property or the attribute) is stored per JavaScript world, and the isolated one sees none of them
  // (measured: `onclick` reads null there, as do `getEventListeners` and `DOMDebugger`). A missing set
  // is a ReferenceError, so a sweep that skipped the hand-off cannot read "no handlers".
  var HANDLERS = irisHandlerSet;
  __PROLOGUE__
  // EVERY MEMBER OF A NODE THE SWEEP CLIMBS OR LISTS IS READ THROUGH `irisDom` (C-10, 2026-12-03): a `<form>` answers a
  // control NAMED `parentElement` or `assignedSlot` before its own member, so `parentOf` stepped from a clickable div
  // into the control, `ownsClicks` took the control for the thing the div sits inside, and the div was "in the
  // listing already": the sweep read ZERO clickable nodes (not unread) and `observe` said `observed` (complete) over a
  // page with a clickable it could not name, so `check hidden` on it passed. A name on `getAttribute`, `matches` or
  // `getBoundingClientRect` only made the sweep throw (unread, fail closed). See the `own` piece.
  function roleOf(el){
    var r = irisDom.attr(el, 'role');
    if (!r) return null;
    return r.trim().split(/\s+/)[0].toLowerCase();
  }
  function addressable(el){
    if (irisDom.matches(el, ADDRESSABLE)) return true;
    var r = roleOf(el);
    return !!(r && ROLES[r]);
  }
  // A NARROWER QUESTION than `addressable`: see _OWNS_CLICKS_SELECTOR.
  function ownsClicks(el){
    if (irisDom.matches(el, OWNS)) return true;
    var r = roleOf(el);
    return !!(r && ROLES[r]);
  }
  // THE FLAT TREE, which is the tree `cursor` actually inherits down and the
  // tree a click actually travels up. Two hops the light DOM does not have:
  //
  //   - `assignedSlot` FIRST. Slotting a `<span>` label into a component's own
  //     `<button>` is the canonical usage of every shadow-DOM library, and the
  //     span inherits that button's `cursor: pointer` through the flat tree
  //     while `parentElement` walks span -> host -> body and never meets the
  //     button. Measured: `<my-btn><span id=lbl>Save</span></my-btn>` over a
  //     shadow `<button style="cursor:pointer"><slot></slot></button>` reported
  //     `span#lbl "Save"` as unaddressable, in a listing that already carried
  //     `[e1] button "Save"`.
  //   - THE HOST, because `parentElement` is null at a shadow root's top, so
  //     without it the walk stops inside the component.
  function parentOf(el){
    var slot = irisDom.slot(el);
    if (slot) return slot;
    var up = irisDom.parentEl(el);
    if (up) return up;
    var root = irisDom.rootNode(el);
    return (root && irisDom.host(root)) || null;
  }
  // PIERCES OPEN SHADOW ROOTS, because `parentOf` deliberately crosses one
  // upward and an asymmetry between the two is a false RED: measured,
  // `<div onclick><my-btn>Save</my-btn></div>` whose component wraps a real
  // `<button>` reported the div as unaddressable in a listing that already
  // carried `[e1] button "Save"`. Every app in this check's measured population
  // is light-DOM, so a shadow-DOM design system (Lit, Shoelace, Material Web,
  // Ionic, Vaadin) is exactly the population P4-12 says a sample must not
  // exclude. Cheap because it runs only after both light-DOM tests have failed.
  function scopeHoldsAddressable(scope){
    if (irisDom.qsa(scope, ADDRESSABLE).length > 0) return true;
    var roled = irisDom.qsa(scope, '[role]');
    for (var i = 0; i < roled.length; i++){
      var r = roleOf(roled[i]);
      if (r && ROLES[r]) return true;
    }
    return false;
  }
  function holdsAddressable(root){
    var found = false;
    function visit(scope){
      if (scopeHoldsAddressable(scope)){ found = true; return false; }
    }
    irisWalkRoots(root, visit, null);
    return found;
  }
  // IS `cursor: pointer` DECLARED HERE, or merely inherited from an ancestor.
  // `cursor` INHERITS, and treating an inherited value as an affordance was a
  // measured false red on ordinary correct forms: `label{cursor:pointer}` with
  // a `<span>` inside is the standard checkbox row, the label itself is
  // excluded because its `control` is addressable, and the span then read as a
  // clickable node iris cannot address. Measured on a plain sign-in form and on
  // Material UI's own emitted markup, one finding per FormControlLabel, and
  // since `locators.resolve` derives `complete` from the state, that took
  // `check hidden` on an unrelated node to `unverified` on a healthy page.
  //
  // The element where the value ORIGINATES is the one the author put the
  // affordance on. A consequence worth knowing: a list that declares pointer on
  // the container and again on each row reports the CONTAINER once rather than
  // each row, which under-counts. That is the conservative direction for a
  // reading that takes `observed` away.
  function hasHandler(el){
    return HANDLERS.has(el);
  }
  // Does this element SPEAK FOR the pointer region it originates: is it one
  // clickable thing, rather than a container that styled a group of them.
  function ownsRegion(el){
    return hasHandler(el) || ownsClicks(el)
           || (irisDom.tag(el) === 'LABEL' && el.control);
  }
  function declaresPointer(el){
    if (getComputedStyle(el).cursor !== 'pointer') return false;
    // WHERE THE REGION STARTS, not merely whether the parent has it. Comparing
    // against the immediate parent alone was a measured FALSE GREEN in the
    // cursor arm, which is the arm that finds such rows: a container declaring
    // `cursor: pointer` for its rows is excused as `wrapped` if it holds any
    // link at all, and then every row under it computes pointer with a
    // pointer-computing parent and is dropped before anything else runs.
    // Measured through `observe`: a card shape (two clickable divs plus one
    // `<a href>`) inside a `<div style="cursor:pointer">` read `observed`,
    // `offtree_clickable: 0`, with the cards nowhere, while the identical page
    // with the pointer on the rows read `observed-partial` with both.
    var origin = el, p = parentOf(el), hops = 0;
    while (p && hops < 64 && getComputedStyle(p).cursor === 'pointer'){
      origin = p; p = parentOf(p); hops++;
    }
    if (origin === el) return true;
    // A PAGE-WIDE CURSOR NAMES NOTHING. `body{cursor:pointer}` would otherwise
    // make every text node on the page a candidate, so it turns the cursor arm
    // off for that page rather than filling the reading with prose. The handler
    // arm is unaffected, and this is stated in the docstring as a blindness.
    var originTag = irisDom.tag(origin);
    if (originTag === 'BODY' || originTag === 'HTML') return false;
    // The region's origin is ONE CLICKABLE THING (it has its own handler, or it
    // is a control): everything inside it is that thing, so a card's standfirst
    // is not a second finding. If the origin merely STYLED the region, it did
    // not speak for its rows and they are judged on their own.
    return !ownsRegion(origin);
  }
  function classify(el){
    if (out.examined >= %d){ out.truncated = true; return false; }
    out.examined++;
    if (addressable(el)) return true;
    // A LABEL IS NOT A HOLE. Labels carry `cursor: pointer` constantly, and
    // clicking one activates a control that is in the tree already.
    if (irisDom.tag(el) === 'LABEL' && el.control) return true;
    // A DISABLED CONTROL IS NOT CLICKABLE SURFACE. Nobody can click it, so
    // "clickable and unaddressable" is the wrong description of it. Measured on
    // Shoelace's own docs, a shadow-DOM design system: a DISABLED `<sl-button>`
    // renders its shadow content as an `<a>` with no `href` while the host keeps
    // `cursor: pointer`, so it was the one finding on that page and it is not a
    // hole in anything. This is NOT `occlusion.py`'s rule inverted: there a
    // disabled control must still be HIT-TESTED, because `pointer-events: none`
    // is how disabling is done and it changes what `elementFromPoint` answers.
    // Here the question is whether a user has clickable surface iris cannot
    // reach, and a disabled control is not surface.
    if (irisDom.has(el, 'disabled') || irisDom.attr(el, 'aria-disabled') === 'true') return true;
    var handler = hasHandler(el);
    if (!handler && !declaresPointer(el)) return true;
    if (irisCssHidden(el)){
      return true;
    }
    var r = irisDom.rect(el);
    if (r.width * r.height <= 1) return true;
    for (var a = parentOf(el); a; a = parentOf(a)){
      // INSIDE SOMETHING WHOSE CLICKS THESE ARE: it is in the listing already.
      if (ownsClicks(a)) return true;
      // A LABEL OWNS ITS SUBTREE TOO, for the reason `declaresPointer` records:
      // the row is one control and the span in it is not a second one.
      if (irisDom.tag(a) === 'LABEL' && a.control) return true;
      if (counted && counted.has(a)){
        // A REDUNDANT AFFORDANCE INSIDE A CARD ALREADY COUNTED is one card, not
        // one finding per descendant. A descendant with its OWN handler is a
        // DISTINCT control (a kebab menu inside a clickable card) and breaks
        // out to be counted: swallowing it was how an incidental ancestor
        // silently excused a real finding.
        if (!handler){ out.nested++; return true; }
        break;
      }
    }
    // WRAPPED IS NOT A HOLE. A clickable card around its own title link goes
    // somewhere an agent can already reach, and counting those makes `observed`
    // unreachable on the commonest layout on the web.
    //
    // IT MUST NOT JOIN `counted`, and the first version added it one line
    // earlier, which made it an AMNESTY OVER ITS WHOLE SUBTREE rather than an
    // excuse for itself. One `document.body.onclick = fn` (the delegated router
    // this module's own docstring says modern apps use) made `<body>` a wrapped
    // candidate and every card on the page `nested`: measured, three findings
    // and `observed-partial` became zero findings and `observed`, exit 0, on the
    // identical page plus that one line. The check switched itself off on
    // exactly the apps it was written for.
    if (holdsAddressable(el)){
      out.wrapped++;
      return true;
    }
    if (counted) counted.add(el);
    // COUNTED AFTER THE WRAPPED BRANCH, or the breakdown contradicts the total:
    // these are presented as the split of `n_clickable`, and incrementing them
    // first reported "1 clickable node(s) ... (2 by cursor:pointer alone)".
    if (handler) out.handler++; else out.cursor_only++;
    out.n_clickable++;
    __RECORD__
    return true;
  }
  function look(root){
    return irisWalkRoots(root, null, function(el){
      if (!classify(el)) return false;
      var tag = irisDom.tag(el);
      if (tag === 'IFRAME' || tag === 'FRAME') out.unread_scopes++;
    });
  }
  look(document);
  __TAIL__
})()