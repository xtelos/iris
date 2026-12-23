(function(){
  /*@iris:own*/
  /*@iris:describe*/
  /*@iris:cssHidden*/
  /*@iris:flatParent*/
  /*@iris:walkRoots*/
  var de = document.documentElement;
  var vw = de.clientWidth, vh = de.clientHeight; /*@picture*/
  var sx = window.scrollX, sy = window.scrollY;
  // THE COUNTS ARE SEPARATE FROM THE LISTS, and the first version had no such
  // thing: `summary()` counted the SLICED lists, so 37 off-viewport nodes were
  // reported as 6 with nothing saying otherwise. `occlusion` and `images` both
  // keep an uncapped count beside a capped listing; this said it did and did
  // not.
  var out = {off_left: [], off_right: [], above: [], n_off_left: 0,
             n_off_right: 0, n_above: 0, sr_only: 0,
             off_canvas: 0, below_fold: 0, on_screen: 0, examined: 0,
             truncated: false, viewport: [vw, vh]};
  // TEXT-BEARING LEAVES AND CONTROLS, never every element. A wrapper inherits
  // its child's position, so counting both reports one piece of content many
  // times and the numbers stop meaning anything.
  // THE WALK CROSSES OPEN SHADOW ROOTS (P6-07), so a string inside a web component is counted
  // where it is rather than not at all. `continue` below became `return`, and the ancestor
  // climb for the off-canvas test goes through the host (`irisFlatParent`).
  irisWalkRoots(de, null, function(el){
    if(out.examined >= %d){ out.truncated = true; return false; }
    var isControl = irisDom.matches(el,
      'a[href], button, input, select, textarea, summary, [role=button], [role=link]');
    var ownText = '';
    var kids = irisDom.kids(el);
    for(var n = 0; n < kids.length; n++){
      if(irisDom.type(kids[n]) === 3) ownText += kids[n].nodeValue;
    }
    ownText = ownText.trim();
    if(!ownText && !isControl) return true;
    if(irisCssHidden(el)) return true;
    var r = irisDom.rect(el);
    var st = getComputedStyle(el);
    // A ZERO RECT WITH VISIBLE OVERFLOW STILL SHOWS ITS TEXT, and dropping it
    // made this reading examine a NARROWER population than the residual it
    // claims to close. `assertions.shows()` deliberately keeps exactly this
    // shape and walks into it. Measured: a `width:0;height:0;overflow:visible`
    // div at `left:-10000px` read `on_screen` here while `_VISIBLE_TEXT`
    // carried "Order confirmed".
    if(r.width === 0 && r.height === 0 && st.overflow !== 'visible') return true;
    out.examined++;
    var docLeft = r.left + sx, docTop = r.top + sy;
    var entry = {name: irisDescribe(el), text: ownText.slice(0, 40),
                 left: Math.round(docLeft), top: Math.round(docTop),
                 w: Math.round(r.width), h: Math.round(r.height)};
    // GEOMETRY FIRST, AND SR-ONLY IS AN ATTRIBUTE RATHER THAN A BUCKET. The
    // first version tested sr-only BEFORE the buckets and `continue`d, which
    // swallowed off-viewport content that is not sr-only by anyone's
    // definition and biased the zero the whole recommendation rests on.
    // Measured: a 400x200 panel at `left:-3000px` carrying "Order confirmed,
    // charged $412.00" with a decorative `clip-path` read `sr_only`, summary
    // empty, while `assertions._VISIBLE_TEXT` carried its text: the exact
    // residual, invisible to the reading built to close it. A 2x2 off-screen
    // button went the same way.
    //
    // The canonical sr-only recipe is CLIPPED to a 1px box rather than moved,
    // so it is genuinely on-screen by geometry, and `sr_only` still counts
    // those: that is what the field was for. What it must not do is consume an
    // off-viewport node on its way past.
    var clipped = (st.clip && st.clip !== 'auto')
                  || (st.clipPath && st.clipPath !== 'none');
    var tiny = r.width * r.height <= 4;
    entry.sr_only = !!((clipped || tiny) && st.position !== 'static');
    if(docLeft + r.width <= 0){ out.n_off_left++; out.off_left.push(entry); }
    else if(docTop + r.height <= 0){ out.n_above++; out.above.push(entry); }
    else if(docLeft >= vw){ out.n_off_right++; out.off_right.push(entry); }
    else if(docTop >= vh){ out.below_fold++; return true; }
    else { if(entry.sr_only) out.sr_only++; else out.on_screen++; return true; }
    // OFF-CANVAS is a JUDGEMENT ABOUT THE ANCESTOR, not about this node: a
    // drawer moves as one panel and every string inside it is off-screen for
    // the same single reason. Counted so the listing's own numbers can say how
    // much of the off-viewport content is one panel.
    for(var a = irisFlatParent(el); a; a = irisFlatParent(a)){
      var ast = getComputedStyle(a);
      if(ast.position !== 'fixed' && ast.position !== 'absolute') continue;
      // AN ACTUAL OFFSET, not any transform. `transform !== 'none'` matched a
      // decorative `rotate(2deg)`, so the number said how much off-viewport
      // content had any transformed positioned ancestor rather than how much of
      // it was one panel, which is what the comment above claims. And
      // `parseFloat('auto')` is NaN and `NaN < -50` is false, so the left/right
      // half silently never fired for the commonest idiom.
      var moved = false;
      var m = ast.transform;
      if(m && m !== 'none'){
        var nums = m.replace(/^matrix3?d?\(/, '').replace(/\)$/, '').split(',');
        // translateX is the 5th value of a 2D matrix and the 13th of a 3D one.
        var tx = parseFloat(nums.length > 12 ? nums[12] : nums[4]);
        if(!isNaN(tx) && Math.abs(tx) > 50) moved = true;
      }
      var l = parseFloat(ast.left), rr = parseFloat(ast.right);
      if((!isNaN(l) && l < -50) || (!isNaN(rr) && rr < -50)) moved = true;
      if(moved){ out.off_canvas++; break; }
    }
  });
  out.off_left = out.off_left.slice(0, %d);
  out.off_right = out.off_right.slice(0, %d);
  out.above = out.above.slice(0, %d);
  return JSON.stringify(out);
})()