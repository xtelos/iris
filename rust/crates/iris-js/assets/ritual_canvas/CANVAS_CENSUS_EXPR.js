
(function(){
  /*@iris:own*/
  /*@iris:walkRoots*/
  /*@iris:frameScope*/
  // The paint read's exact domain: the top document, nothing else.
  var own = document.querySelectorAll("canvas");
  var readable = 0, visible = 0;
  for (var k = 0; k < own.length; k++) {
    var c = own[k];
    // READABLE is exactly what _CANVAS_PAINT_EXPR will attempt: a non-zero
    // backing store. VISIBLE additionally requires a box on screen. They are
    // NOT the same question and conflating them broke both directions at once:
    // a zero-sized font-metrics helper canvas is unreadable and nagging about it
    // on every page is how an arm stops being read, while a `display:none`
    // canvas in an inactive tab panel has no client rect and IS readable
    // (measured, painted: 16384), so gating on visibility hid a real one.
    if (c.width > 0 && c.height > 0) {
      readable++;
      if (irisDom.rects(c).length > 0) visible++;
    }
  }
  // Everything iris can SEE the existence of but cannot read into.
  var shadowCanvases = 0, frames = 0, embeds = 0;
  irisWalkRoots(document, null, function(e, root){
    var tag = (irisDom.tag(e) || "").toLowerCase();
    var scope = irisFrameScope(e);
    if (scope === "frame") frames++;
    else if (scope === "embed") embeds++;
    if (root !== document && tag === "canvas") shadowCanvases++;
  });
  return JSON.stringify({
    total: own.length,
    readable: readable,
    visible: visible,
    frames: frames,
    embeds: embeds,
    shadow_canvases: shadowCanvases
  });
})()
