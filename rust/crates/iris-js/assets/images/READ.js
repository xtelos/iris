(function(){
  /*@iris:own*/
  /*@iris:walkRoots*/
  /*@iris:cssHidden*/
  var out = {groups: [], total: 0, loading: 0, sourceless: 0, hidden: 0,
             unread_scopes: 0};
  var seen = 0;
  var byOrigin = Object.create(null);
  // THE OWNERSHIP KEY. Whose an image is stays PYTHON's decision
  // (`netwatch.in_scope`, which needs the policy and the profile's declared
  // hosts), so the page only groups by the part of the source that decision
  // reads: scheme and authority, with a `blob:` / `filesystem:` wrapper
  // stripped. THE KEY IS NOT THE WHOLE SOURCE, and for `file:` that matters:
  // `file:///x/a.png` keys to `file://`, which Python files as the page's own,
  // whereas the full source parses to a scheme with no host and `in_scope`
  // answers False for every hostless pair, so every image on a `file:` page
  // would read as somebody else's (main's false green, measured). A source with
  // no `scheme://` at its START keys to the empty string, which Python files as
  // the page's own: `://` inside a `data:` payload is not an authority (an
  // inline SVG's `xmlns='http://www.w3.org/2000/svg'` filed a broken inline image
  // as www.w3.org's, a false green). This is `netwatch._split_scheme`'s rule.
  function originKey(src){
    var s = src;
    for (;;) {
      if (s.indexOf('blob:') === 0) s = s.slice(5);
      else if (s.indexOf('filesystem:') === 0) s = s.slice(11);
      else break;
    }
    var at = s.indexOf('://');
    if (at <= 0 || !/^[A-Za-z][A-Za-z0-9+.-]*$/.test(s.slice(0, at))) return '';
    return s.slice(0, at + 3) + s.slice(at + 3).split('/')[0];
  }
  function look(root){
    irisWalkRoots(root, function(r){
      var imgs = irisDom.qsa(r, 'img');
      for (var i = 0; i < imgs.length; i++) classify(imgs[i]);
    }, function(el){
      var tag = irisDom.tag(el);
      if (tag === 'IFRAME' || tag === 'FRAME') out.unread_scopes++;
    });
  }
  function classify(im){
    out.total++;
    if (!im.complete) { out.loading++; return; }
    if (im.naturalWidth > 0) return;
    var src = im.currentSrc || '';
    // NO SOURCE IS NOT A FAILURE. An `<img>` with no `src`, or `src=""`, reports
    // complete:true and naturalWidth:0 exactly like a broken one, and a
    // `data-src` placeholder waiting for a lazy-loader is that shape.
    if (!src) { out.sourceless++; return; }
    // NOTHING NOBODY CAN SEE IS A HOLE IN THE PAGE, asked with the instrument
    // the rest of this repo already uses. `getClientRects().length` alone
    // answered the question two different ways on one page: a `display: none`
    // image was excluded and its twin inside a CLOSED `<details>` was counted.
    if (irisCssHidden(im)) {
      out.hidden++; return;
    }
    // A TRACKING BEACON IS NOT A HOLE EITHER. An in-DOM `<img width=1 height=1>`
    // pointing at an analytics endpoint that answers 200 with an empty body is
    // complete, sourced, visible and decodes to nothing, and it is on an
    // enormous number of real pages. Measured: it fired `fail:images` on an
    // otherwise perfect page. Nothing meaningful is ever displayed in one CSS
    // pixel, so an area that small is not a hole anybody can see.
    var r = irisDom.rect(im);
    if (r.width * r.height <= 1) { out.hidden++; return; }
    // NEVER BREAK THE SCAN, AND NEVER CAP BEFORE THE SPLIT. Every broken image
    // is COUNTED against its origin; only the NAMES kept per origin stop.
    var key = originKey(src);
    var g = byOrigin[key];
    if (!g) {
      g = {origin: key, count: 0, entries: []};
      byOrigin[key] = g;
      out.groups.push(g);
    }
    g.count++;
    if (g.entries.length < %d) {
      g.entries.push({src: src, alt: (im.alt || '').slice(0, 40), i: seen});
    }
    seen++;
  }
  look(document);
  out.broken_total = seen;
  return JSON.stringify(out);
})()