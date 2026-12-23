
(function(){
  /*@iris:walkRoots*/
  var here = location.origin, out = [];
  var seen = Object.create(null);
  // OPEN SHADOW ROOTS ARE WALKED (P6-07): a nav built from web components is where an app's
  // routes live, and the light DOM alone never listed them.
  irisWalkRoots(document, function(root){
    var all = root.querySelectorAll('a[href]');
    for (var i = 0; i < all.length && out.length < 500; i++) {
      var u;
      try { u = new URL(all[i].getAttribute('href'), location.href); }
      catch (e) { continue; }
      if (u.origin !== here) continue;
      // The FRAGMENT is kept, because a hash route is a route: every route of a
      // hash-routed app is one, and dropping it would collapse a whole app to "/".
      var p = u.pathname + u.search + u.hash;
      if (seen[p]) continue;
      seen[p] = 1;
      out.push(p);
    }
    return out.length < 500;
  }, null);
  return JSON.stringify(out);
})()
