
  /*@iris:own*/
  /*@iris:rootOf*/
  function irisWalkRoots(root, onRoot, onEl){
    if (onRoot && onRoot(root) === false) return false;
    // The START element's own root (a `<body>` is a legal host): `querySelectorAll` below
    // excludes the start, so without this line it was never visited.
    var own = irisDom.type(root) === 1 ? irisRootOf(root) : null;
    if (own && irisWalkRoots(own, onRoot, onEl) === false) return false;
    var all = irisDom.qsa(root, '*');
    for (var i = 0; i < all.length; i++){
      var el = all[i];
      if (onEl && onEl(el, root) === false) return false;
      var inner = irisRootOf(el);
      if (inner && irisWalkRoots(inner, onRoot, onEl) === false) return false;
    }
    return true;
  }
