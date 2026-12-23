
  /*@iris:own*/
  /*@iris:rootOf*/
  function irisFlatKids(n){
    if (irisDom.type(n) === 1 && irisDom.local(n) === 'slot' && n.assignedNodes) {
      var a = n.assignedNodes({flatten: true});
      if (a.length) return a;
    } else if (irisDom.type(n) === 1 && irisRootOf(n)) {
      return irisDom.kids(irisRootOf(n));
    }
    return irisDom.kids(n);
  }
  function irisFlatWalk(root, visit, limit){
    var stack = [root], seen = 0;
    while (stack.length) {
      var n = stack.pop();
      if (++seen > limit) return false;
      var r = visit(n);
      if (r === false) return false;
      if (r === 'skip') continue;
      var k = irisFlatKids(n);
      for (var i = k.length - 1; i >= 0; i--) stack.push(k[i]);
    }
    return true;
  }
