
  /*@iris:own*/
  function irisFallbackHidden(el){
    for (var n = el, d = 0; n && d < 1024; n = irisDom.parentNode(n), d++)
      if (irisDom.type(n) === 1 && irisDom.local(n) === 'slot' && n.assignedNodes
          && n.assignedNodes().length > 0) return true;
    return false;
  }
