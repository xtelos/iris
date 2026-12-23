(function(){ /*iris-clipping-probe*/
  /*@iris:flatParent*/
  /*@iris:walkRoots*/
  /*@iris:cssHidden*/
  /*@iris:clipBox*/
  /*@iris:frameScope*/
  var SEL = %s, LIMIT = %d, WALK = %d, MAXEX = %d;
  var P = Element.prototype;
  var matches = P.matches, getAttr = P.getAttribute, gbr = P.getBoundingClientRect;
  var localName = Object.getOwnPropertyDescriptor(P, 'localName').get;
  var textContent = Object.getOwnPropertyDescriptor(Node.prototype, 'textContent').get;
  var HTML = 'http://www.w3.org/1999/xhtml';
  var out = {controls_total: 0, fully_clipped: 0, partly_clipped: 0,
             by_kind: {non_scrolling: 0, scroller: 0, collapsed: 0},
             unknown_clip: 0, tiny_skipped: 0, not_rendered: 0, scanned: 0, unscanned: 0,
             unscanned_at_least: false, truncated: false, unread_frames: 0, examples: []};
  var full = [], part = [];
  var IMPLICIT = {a: 'link', button: 'button', select: 'combobox', textarea: 'textbox',
                  summary: 'button'};
  var INPUT = {checkbox: 'checkbox', radio: 'radio', submit: 'button', button: 'button',
               reset: 'button', image: 'button', range: 'slider', number: 'spinbutton',
               search: 'searchbox'};
  function roleOf(el){
    var r = getAttr.call(el, 'role');
    if (r) return r.trim().split(/\s+/)[0].slice(0, 80);
    var t = localName.call(el);
    if (t === 'input') return INPUT[(getAttr.call(el, 'type') || '').toLowerCase()] || 'textbox';
    return IMPLICIT[t] || (getAttr.call(el, 'contenteditable') !== null ? 'textbox' : '');
  }
  function nameOf(el){
    var s = getAttr.call(el, 'aria-label') || '';
    if (!s) s = textContent.call(el) || '';
    if (!s.trim()) s = getAttr.call(el, 'value') || getAttr.call(el, 'title')
                       || getAttr.call(el, 'placeholder') || getAttr.call(el, 'alt') || '';
    return String(s).replace(/\s+/g, ' ').trim().slice(0, 200);
  }
  // ONE AXIS of the clipper against the control: 0 the axis does not cut it, 1 it cuts it and scrolling that
  // axis could bring it back, 2 it cuts it and nothing the person can do on that axis reveals it. `lo`/`hi`
  // are the control's edges relative to the clipper's client box and `size` its client size, all in the
  // clipper's own layout px. An axis CUTS a fully clipped control when it leaves nothing of it (a card one
  // pixel taller than its track is not what hid it), and a partly clipped one when it leaves under
  // `irisClipSurvives` of it. The control is reachable when its place in the scrolled content (its edges plus
  // the current scroll offset) meets the scrollable range: [0, span] left to right, [size - span, size] when the
  // axis runs backwards (rtl), either side in a vertical writing mode (a simplification, said in the docstring).
  function axisState(lo, hi, size, scroll, extent, scrollable, back, both, full){
    var seen = Math.min(hi, size) - Math.max(lo, 0);
    if (full ? seen > 0.5 : seen >= (hi - lo) * irisClipSurvives) return 0;
    if (!scrollable) return 2;
    var span = Math.max(extent, size);
    var from = (back || both) ? size - span : 0, to = both ? span : (back ? size : span);
    return Math.min(hi + scroll, to) - Math.max(lo + scroll, from) > 0.5 ? 1 : 2;
  }
  // THE KIND is decided per axis, by the axis that cut: `overflow-x: hidden` computes the other axis to `auto`,
  // and a box that is `auto` on the axis that did NOT cut the control is not a scroller for it.
  function kindOf(by, r, full){
    if (irisDom.ns(by) !== HTML) return 'non_scrolling';
    var cs = getComputedStyle(by);
    var cw = irisDom.clientWidth(by), ch = irisDom.clientHeight(by);
    // A box with no area has no scrollbar and no wheel target: nobody scrolls it.
    if (cw === 0 || ch === 0) return 'collapsed';
    var b = gbr.call(by);
    var ow = irisDom.offsetWidth(by), oh = irisDom.offsetHeight(by);
    var sx = ow > 0 ? b.width / ow : 1, sy = oh > 0 ? b.height / oh : 1;
    var l = b.left + irisDom.clientLeft(by) * sx, t = b.top + irisDom.clientTop(by) * sy;
    var vertical = !!cs.writingMode && cs.writingMode.indexOf('horizontal') !== 0;
    var scrolls = /^(auto|scroll|overlay)$/;
    var x = axisState((r.left - l) / sx, (r.right - l) / sx, cw, irisDom.scrollLeft(by), irisDom.scrollWidth(by),
                      scrolls.test(cs.overflowX), cs.direction === 'rtl', vertical, full);
    var y = axisState((r.top - t) / sy, (r.bottom - t) / sy, ch, irisDom.scrollTop(by), irisDom.scrollHeight(by),
                      scrolls.test(cs.overflowY), false, vertical, full);
    return (x === 1 || y === 1) && x !== 2 && y !== 2 ? 'scroller' : 'non_scrolling';
  }
  var walked = 0;
  irisWalkRoots(document.documentElement, null, function(el){
    if (++walked > WALK) { out.truncated = true; out.unscanned_at_least = true; return false; }
    var scope = irisFrameScope(el);
    var isControl = matches.call(el, SEL);
    if (!isControl && !scope) return true;
    if (isControl && out.scanned >= LIMIT) { out.truncated = true; out.unscanned++; return true; }
    if (irisCssHidden(el)) { if (isControl) { out.scanned++; out.not_rendered++; } return true; }
    var r = gbr.call(el);
    var drawn = r.width > 0 && r.height > 0;
    if (scope && drawn) out.unread_frames++;
    if (!isControl) return true;
    out.scanned++;
    if (!drawn) { out.not_rendered++; return true; }
    out.controls_total++;
    // A 1px skip link is set aside, counted in the total and judged by nobody.
    if (r.width <= 1.5 || r.height <= 1.5) { out.tiny_skipped++; return true; }
    var cb = irisClipBox(el, [r.left, r.top, r.right, r.bottom], true);
    var clipped = null, left = null;
    if (!cb.box) clipped = 'fully';
    else {
      var w = cb.box[2] - cb.box[0], h = cb.box[3] - cb.box[1];
      if (w * h < r.width * r.height * irisClipSurvives) { clipped = 'partly'; left = [cb.box[0], cb.box[1], w, h]; }
      else if (cb.unknown) { out.unknown_clip++; return true; }
    }
    if (!clipped) return true;
    var by = cb.by, kind = by ? kindOf(by, r, clipped === 'fully') : 'non_scrolling';
    if (clipped === 'fully') { out.fully_clipped++; out.by_kind[kind]++; }
    else out.partly_clipped++;
    var bucket = clipped === 'fully' ? full : part;
    if (bucket.length < MAXEX) {
      bucket.push({clipped: clipped, kind: kind, role: roleOf(el), name: nameOf(el),
                   by: {tag: by ? localName.call(by) : '', role: by ? (getAttr.call(by, 'role') || '').slice(0, 80) : ''},
                   rect: [r.left, r.top, r.width, r.height], visible: left});
    }
  });
  out.examples = full.concat(part).slice(0, MAXEX);
  return JSON.stringify(out);
})()