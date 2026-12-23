
function(){
  var el = this;
  /*@iris:describeNode*/
  /*@iris:boxVisible*/
  /*@iris:deepFromPoint*/
  /*@iris:candidates*/
  /*@iris:probePoints*/
  /*@iris:secretField*/
  return new Promise(function(resolve){
    // P6-05: whether this is a credential field, read here because the gate is the one reading
    // every verb takes BEFORE it dispatches or refuses, so even a step that never dispatched
    // (a covered password box) is known to be one and its typed value is never logged.
    var out = {attached: !!el.isConnected, credential_field: irisSecretField(el)};
    if(!out.attached) return resolve(JSON.stringify(out));
    var cs = getComputedStyle(el);
    var a = el.getBoundingClientRect();
    out.box = [a.x, a.y, a.width, a.height];
    out.visible = irisBoxVisible(a, cs);
    // :disabled, NOT el.disabled. The IDL property reflects the content
    // ATTRIBUTE only, so a control inside <fieldset disabled> reports
    // el.disabled false while being genuinely unable to receive anything.
    // Measured: observe() printed `disabled` on the row while check() said
    // actionable, in the same session, and a real dispatched click fired no
    // event at all.
    out.enabled = !(el.matches && el.matches(":disabled"))
                  && !el.disabled && el.getAttribute("aria-disabled") !== "true";
    // WHETHER `disabled` IS THE BROWSER'S OR NOT AT ALL (P6-13 review). On an element with no native
    // `disabled` (a custom element, a `div role=button`) the world reads `el.disabled` as absent,
    // and a class that defines `get disabled()` keeps it on the PAGE'S prototype: `_measure` asks
    // the page's world for exactly those, and only ever lets the answer REFUSE.
    out.native_disabled = ("disabled" in el);
    requestAnimationFrame(function(){ requestAnimationFrame(function(){
      var b = el.getBoundingClientRect();
      out.stable = a.x === b.x && a.y === b.y && a.width === b.width
                   && a.height === b.height;
      // CLIPPED TO THE VIEWPORT, not the raw box. An element straddling an edge
      // is clickable on the part you can see, and taking the centre of the full
      // box called a half-visible bottom dock `unverified:offscreen` while a
      // person could click it.
      //
      // THE LINE BOXES, NOT THE BOUNDING BOX (P6-36, `irisProbePoints`, the one occlusion's sweep
      // asks). A link wrapped over two lines has a bounding box that spans the paragraph between
      // them, so every candidate on it resolved to the `<p>` and `act` refused a link a person
      // clicks: `fail:actionability`, "resolved to p". An element with one client rect is probed
      // exactly as before; a wrapped one gets the candidates of each line box, largest first.
      var pp = irisProbePoints(el);
      out.in_viewport = pp.inView;
      out.point = [b.x + b.width / 2, b.y + b.height / 2];
      if(out.in_viewport){
        // A LIST OF CANDIDATES, centre first, and the reason is a sticky header.
        // Taking the centre alone made iris refuse anything whose middle sat in
        // the header band, which on a real site is any control the previous
        // action happened to scroll there, and it reported fail:actionability:
        // an accusation against an app whose field was clickable two pixels
        // lower. Every candidate must still satisfy the SAME predicate, so a
        // genuinely covered element is refused exactly as before.
        // Fractions of the CLIPPED box, never pixel insets. The near-corners
        // at 0.03 and 0.97 are what reaches a strip too thin for the grid: a
        // cover leaving 4 visible pixels along the bottom of a 100px control
        // hides every grid row, whose lowest sits at 0.75. Proportional rather
        // than a fixed inset because a 3px inset on a 4px strip is most of it.
        var cands = pp.cands;
        var firstTop = null, hitAt = null, tried = 0;
        for(var i = 0; i < cands.length && !hitAt; i++){
          var x = cands[i][0], y = cands[i][1];
          if(x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) continue;
          tried++;
          // RETARGET THROUGH SHADOW ROOTS (irisDeepFromPoint). elementFromPoint
          // answers with the shadow HOST, so without this every control in every
          // web component (Lit, Shoelace, Vaadin, most design systems) was
          // reported fail:actionability naming its own host as the interceptor:
          // a false accusation against an app whose button works fine.
          var top = irisDeepFromPoint(x, y);
          if(i === 0) firstTop = top;
          // The probe's own predicate: an element or its descendant receiving
          // the click is fine, anything else is interception.
          if(top && (top === el || el.contains(top))) hitAt = [x, y];
        }
        out.points_tried = tried;
        // The interceptor NAMED is the one at the centre, because that is the
        // point a person would aim at and the most useful thing to report.
        out.top = irisDescribeNode(firstTop);
        out.hit = !!hitAt;
        out.point = hitAt || cands[0];
        out.point_is_centre = !hitAt || (Math.abs(out.point[0] - (b.x + b.width / 2)) < 1
                                         && Math.abs(out.point[1] - (b.y + b.height / 2)) < 1);
      }
      resolve(JSON.stringify(out));
    })});
  });
}
