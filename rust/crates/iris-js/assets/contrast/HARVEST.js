(function(){
  /*@iris:own*/
  /*@iris:describe*/
  /*@iris:cssHidden*/
  /*@iris:flatParent*/
  /*@iris:walkRoots*/
  /*@iris:clipBox*/
  var de = document.documentElement;
  var vw = de.clientWidth, vh = de.clientHeight; /*@picture*/
  var out = {nodes: [], candidates: 0, truncated: false, unexamined: 0, walk_truncated: false,
             window: [window.scrollX, window.scrollY, window.innerWidth, window.innerHeight,
                      window.devicePixelRatio]};
  // THE WALK CROSSES OPEN SHADOW ROOTS (P6-07), so text inside a web component is a candidate like
  // any other. It is also BOUNDED: past WALK elements it stops and says `truncated`, which a
  // reader treats as "there may be text past here that was never measured".
  var WALK = %d, visited = 0, idx = 0;
  var range = document.createRange();
  irisWalkRoots(de, null, function(el){
    if(++visited > WALK){ out.truncated = true; out.walk_truncated = true; return false; }
    // `<style>`, `<script>`, `<title>` and `<noscript>` carry text nobody
    // renders, and counting them inflated the denominator every docstring here
    // leans on: a page with 30 paragraphs and one inline stylesheet reported 31
    // candidates.
    var tag = irisDom.tag(el);
    if(tag === 'STYLE' || tag === 'SCRIPT' || tag === 'TITLE'
       || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return true;
    var own = '';
    var kids = irisDom.kids(el);
    for(var n = 0; n < kids.length; n++){
      if(irisDom.type(kids[n]) === 3) own += kids[n].nodeValue;
    }
    own = own.trim();
    if(!own) return true;
    var my = idx++;
    // WCAG 2.2 SC 1.4.3 EXEMPTS "inactive user interface components" and "pure decoration". A
    // disabled control (`:disabled`, `aria-disabled="true"`, or inside one) and an `aria-hidden`
    // subtree are inactive or decorative by the page's own declaration, so they are not candidates:
    // neither measured, nor unmeasured, nor counted.
    if(irisDom.matches(el, ':disabled')) return true;
    for(var an = el, ad = 0; an && ad < 1024; an = irisFlatParent(an), ad++){
      if(irisDom.type(an) !== 1) continue;
      var ah = (irisDom.attr(an, 'aria-hidden') || '').toLowerCase();
      var adis = (irisDom.attr(an, 'aria-disabled') || '').toLowerCase();
      if(ah === 'true' || adis === 'true') return true;
      var atag = irisDom.tag(an);
      if((atag === 'BUTTON' || atag === 'SELECT' || atag === 'FIELDSET')
         && irisDom.matches(an, ':disabled')) return true;
    }
    out.candidates++;
    if(out.nodes.length >= %d){
      // PAST THE CAP (P6-33), and `truncated` means TEXT WAS LEFT OUT, not "a 601st candidate
      // existed": that candidate may be hidden, tiny or below the fold, and a sentence on every page
      // that merely sits at the cap would be the false alarm that teaches a reader to skip it. So the
      // cheap half of the harvest's own filters runs here (hidden, under 4px, outside the capture)
      // and `unexamined` counts what survives. It is an UPPER BOUND: the clip and glyph tests, which
      // are the cost the cap bounds, are not run, so some of these would have been dropped later.
      if(!irisCssHidden(el)){
        var r0 = irisDom.rect(el);
        if(r0.width >= 4 && r0.height >= 4 && !(r0.left >= vw || r0.top >= vh
           || r0.left + r0.width <= 0 || r0.top + r0.height <= 0)){
          out.unexamined++;
          out.truncated = true;
        }
      }
      return true;
    }
    if(irisCssHidden(el)) return true;
    var r = irisDom.rect(el);
    if(r.width < 4 || r.height < 4) return true;
    // ONLY WHAT THE CAPTURE CONTAINS. The capture is the layout viewport, so
    // text below the fold is not in the pixels at all and there is nothing to
    // read a backdrop from. Contrast is a claim about what was photographed.
    if(r.left >= vw || r.top >= vh || r.left + r.width <= 0
       || r.top + r.height <= 0) return true;
    // ONLY WHAT IS VISIBLE: the rect through every clipping ancestor, then through the viewport
    // (the layout viewport, `clientWidth`, so a scrollbar is never part of a backdrop). CLIPPED IN
    // BOTH DIRECTIONS, and a sliver under 4px is no backdrop.
    var clip = irisClipBox(el, [r.left, r.top, r.right, r.bottom]);
    var vis = clip.box ? irisMeet(clip.box, [0, 0, vw, vh]) : null;
    if(!vis || vis[2] - vis[0] < 4 || vis[3] - vis[1] < 4) return true;
    // WHERE THE LETTERS ARE, one rect per line of each text node the element owns, kept only
    // where they are visible. No visible letters, no candidate for the pixels.
    var glyphs = [], boxes = 0;
    for(var c = 0; c < kids.length && glyphs.length < 12; c++){
      var tn = kids[c];
      if(irisDom.type(tn) !== 3 || !tn.nodeValue.trim()) continue;
      range.selectNodeContents(tn);
      var rs = range.getClientRects();
      boxes += rs.length;
      for(var k = 0; k < rs.length && glyphs.length < 12; k++){
        var gi = irisMeet([rs[k].left, rs[k].top, rs[k].right, rs[k].bottom], vis);
        if(!gi) continue;
        // ROUNDED INWARD: outward, a rect whose neighbour is a differently coloured box (a badge
        // right after the text) reads one pixel of that box as this text's ink.
        var gx = Math.ceil(gi[0]), gy = Math.ceil(gi[1]);
        var gw = Math.floor(gi[2]) - gx, gh = Math.floor(gi[3]) - gy;
        if(gw >= 1 && gh >= 1) glyphs.push([gx, gy, gw, gh]);
      }
    }
    var st = getComputedStyle(el);
    // A FORM CONTROL PAINTS ITS OWN TEXT THROUGH ITS UA SHADOW, so `Range.getClientRects` over its
    // text node is EMPTY (a `<textarea>`, a listbox `<option>`). That is not "no visible letters":
    // the text is there and the browser will not say where. A textarea's letters are somewhere in
    // its content box and an option's in its own box, so the pixels are searched there. An element
    // whose text is not rendered at all (a `<canvas>` or `<video>` fallback) has no boxes either, and
    // is not a candidate for the pixels.
    if(!boxes){
      if(tag === 'OPTION' || tag === 'TEXTAREA'){
        var parts = [vis];
        if(tag === 'TEXTAREA'){
          // THE CONTENT BOX, less what the control paints that is not its text: the scrollbar sits
          // outside `clientWidth`, and the resize handle is a 15px square in the bottom-right
          // corner of the padding box (drawn in a dark grey that would be read as the ink).
          var f = function(prop){ return parseFloat(st[prop]) || 0; };
          var pl = r.left + irisDom.clientLeft(el), pt = r.top + irisDom.clientTop(el);
          var pr = pl + irisDom.clientWidth(el), pb = pt + irisDom.clientHeight(el);
          var cb = [pl + f('paddingLeft'), pt + f('paddingTop'), pr - f('paddingRight'),
                    pb - f('paddingBottom')];
          parts = [cb];
          if(st.resize !== 'none'){
            parts = [[cb[0], cb[1], Math.min(cb[2], pr - 16), cb[3]],
                     [cb[0], cb[1], cb[2], Math.min(cb[3], pb - 16)]];
          }
        }
        for(var pi = 0; pi < parts.length; pi++){
          var inner = irisMeet(parts[pi], vis);
          if(!inner) continue;
          var ix = Math.ceil(inner[0]), iy = Math.ceil(inner[1]);
          var iw = Math.floor(inner[2]) - ix, ih = Math.floor(inner[3]) - iy;
          if(iw >= 1 && ih >= 1) glyphs.push([ix, iy, iw, ih]);
        }
      }
    }
    if(!glyphs.length) return true;
    // A PARTIALLY TRANSPARENT ANCESTOR MAKES THE DECLARED COLOUR A LIE. The
    // painted colour is a blend iris has not computed, and using `color` there
    // OVERSTATES contrast, which is the direction that matters.
    var faded = false;
    for(var a = el; a; a = irisFlatParent(a)){
      var ast = getComputedStyle(a);
      if(parseFloat(ast.opacity) < 1){ faded = true; break; }
    }
    var size = parseFloat(st.fontSize) || 16;
    var weight = parseInt(st.fontWeight, 10) || 400;
    var svg = irisDom.ns(el) === 'http://www.w3.org/2000/svg';
    var paint = svg ? st.fill : (st.webkitTextFillColor || st.color);
    out.nodes.push({
      idx: my, name: irisDescribe(el), text: own.slice(0, 40), color: paint,
      src: svg ? 'fill' : (paint !== st.color ? '-webkit-text-fill-color' : 'color'),
      fillop: svg ? parseFloat(st.fillOpacity) : 1, clip: clip.unknown,
      size: size, weight: weight, faded: faded, glyphs: glyphs,
      rect: [Math.round(vis[0]), Math.round(vis[1]),
             Math.round(vis[2]) - Math.round(vis[0]), Math.round(vis[3]) - Math.round(vis[1])]
    });
  });
  return JSON.stringify(out);
})()