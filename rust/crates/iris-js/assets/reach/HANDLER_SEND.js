(function(kind, limit){
  var sent = 0, failed = 0, seen = 0, cut = false;
  var dispatch = EventTarget.prototype.dispatchEvent;
  // 2 = a function (a handler), 1 = truthy and not a function (a NAMED member shadowing the property: this pass cannot tell a real handler behind it), 0 = none
  function holds(el){
    var v = [el.onclick, el.onmousedown, el.onpointerdown], shadowed = 0;
    for (var k = 0; k < 3; k++){
      if (typeof v[k] === 'function') return 2;
      if (v[k]) shadowed = 1;
    }
    return shadowed;
  }
  function walk(root){
    var all = root.querySelectorAll('*');
    for (var i = 0; i < all.length; i++){
      var el = all[i];
      if (++seen > limit) { cut = true; return false; }
      var held = holds(el);
      if (held === 1) failed++;
      if (held === 2) {
        // THE PROTOTYPE'S `dispatchEvent`, and a throw is COUNTED (P6-13 review): a form holding
        // `<input name=dispatchEvent>` threw here, nothing was sent for it, and the empty catch left
        // `sent` and `arrived` equal, so a handler element the page withheld read as a complete set.
        try { dispatch.call(el, new Event(kind, {composed: true})); sent++; } catch (e) { failed++; }
      }
      var inner = el.shadowRoot;
      if (inner && inner.nodeType === 11 && walk(inner) === false) return false;
    }
    return true;
  }
  walk(document);
  return JSON.stringify({sent: sent, failed: failed, cut: cut});
})(%s, %d)