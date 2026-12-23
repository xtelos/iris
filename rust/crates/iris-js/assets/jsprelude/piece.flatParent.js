
  /*@iris:rootOf*/
  function irisFlatParent(n){
    var s = irisDom.slot(n);
    if (s) return s;
    var p = irisDom.parentEl(n);
    // A CLOSED host's light child: `assignedSlot` is null for a slot in a closed root (the spec
    // hides it), so the slot is found from the root iris was handed (P7-27).
    if (p && typeof irisClosedList !== 'undefined' && Array.isArray(irisClosedList)
        && irisClosedList.length
        && !irisDom.shadow(p)) {
      var cr = irisRootOf(p);
      if (cr) {
        var slots = irisDom.qsa(cr, 'slot');
        for (var i = 0; i < slots.length; i++) {
          if (slots[i].assignedNodes().indexOf(n) >= 0) return slots[i];
        }
      }
    }
    var pn = irisDom.parentNode(n);
    return p || (pn && irisDom.host(pn)) || null;
  }
