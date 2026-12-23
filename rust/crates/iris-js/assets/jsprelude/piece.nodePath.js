
  /*@iris:own*/
  function irisNodePath(n){
    var parts = [];
    for (var d = 0; n && d < 64; d++, n = irisDom.parentNode(n) || irisDom.host(n)) {
      if (irisDom.type(n) !== 1) continue;
      var i = 1;
      for (var s = irisDom.prevSib(n); s; s = irisDom.prevSib(s))
        if (irisDom.tag(s) === irisDom.tag(n)) i++;
      parts.unshift(irisDom.tag(n).toLowerCase() + "[" + i + "]");
    }
    return parts.join(">");
  }
