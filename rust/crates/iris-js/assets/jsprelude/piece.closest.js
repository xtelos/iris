
  /*@iris:flatParent*/
  function irisClosest(el, sel){
    for (var n = el, d = 0; n && d < 1024; n = irisFlatParent(n), d++)
      if (irisDom.type(n) === 1 && irisDom.matches(n, sel)) return n;
    return null;
  }
