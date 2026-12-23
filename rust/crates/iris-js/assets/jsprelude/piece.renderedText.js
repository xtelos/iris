
  /*@iris:own*/
  /*@iris:rootOf*/
  /*@iris:shows*/
  /*@iris:closest*/
  /*@iris:secretField*/
  function irisRenderedText(start, keepSpace, sink){
    var parts = [], own = new Map();
    function verdict(node){
      var v = own.get(node);
      if (v !== undefined) return v;
      var ok = node === document.body || irisShows(node);
      // A DROPDOWN PAINTS ITS SELECTED OPTION: the options of a menulist `<select>` have no
      // box of their own, so `irisShows(option)` is false for the one text the control draws, and
      // the markup inside ANY option has no box at all. Without this the body's text, `textContent`
      // said `NorwayChile` and a page that is only a dropdown went from `not_blank` to blank. A
      // SELECTED option of a SHOWN single-line select counts; in a listbox the option paints
      // through its own box, so it counts when that box is shown.
      if (!ok) {
        var opt = irisClosest(node, 'option');
        var sel = opt && irisClosest(opt, 'select');
        if (sel && irisShows(sel))
          ok = (sel.multiple || sel.size > 1) ? irisShows(opt) : !!opt.selected;
      }
      var secret = false;
      if (ok && sink) {
        var holder = irisClosest(node, '[autocomplete]');
        secret = irisSecretField(node) || !!(holder && irisSecretField(holder));
      }
      v = {ok: ok, secret: secret};
      own.set(node, v);
      return v;
    }
    function visit(c){
      var t = c.nodeValue;
      if (!t || (!keepSpace && !t.trim())) return;
      var node = irisDom.parentEl(c) || (irisDom.parentNode(c) && irisDom.host(irisDom.parentNode(c)));
      if (!node) return;
      var v = verdict(node);
      if (!v.ok) return;
      if (v.secret) {
        sink.secret = true;
        if (sink.mask) t = new Array(t.length + 1).join('\u2022');
      }
      parts.push(keepSpace ? t : t.trim());
    }
    var stack = [start];
    while (stack.length) {
      var n = stack.pop(), kids = null;
      var nt = irisDom.type(n);
      if (nt === 3) { visit(n); continue; }
      if (nt !== 1 && nt !== 11) continue;
      if (nt === 1 && irisDom.local(n) === 'slot' && n.assignedNodes) {
        var assigned = n.assignedNodes({flatten: true});
        if (assigned.length) kids = assigned;
      } else if (nt === 1 && irisRootOf(n)) {
        kids = irisDom.kids(irisRootOf(n));
      }
      if (!kids) kids = irisDom.kids(n);
      for (var i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
    }
    return parts;
  }
