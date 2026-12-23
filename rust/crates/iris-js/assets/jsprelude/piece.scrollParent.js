
  /*@iris:flatParent*/
  function irisScrollParent(el){
    var n = el;
    for (var i = 0; i < 1024; i++) {
      n = irisFlatParent(n);
      if (!n) return null;
      if (n === document.body || n === document.documentElement) continue;
      var cs = getComputedStyle(n);
      if ((cs.overflowX !== 'visible' && cs.overflowX !== 'clip')
          || (cs.overflowY !== 'visible' && cs.overflowY !== 'clip')) return n;
    }
    return null;
  }
