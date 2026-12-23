/*iris:scroll-restore*/(function(){
  var k = window.__irisScrollKeep;
  if (!k) return JSON.stringify({ok: false, why: 'no ledger was kept in this world'});
  window.__irisScrollKeep = null;
  var bad = 0, n = 0, order = [];
  function held(have, want, size, view){
    var most = Math.max(0, size - view);
    return Math.abs(have - Math.min(want, most)) <= 1;
  }
  window.scrollTo({left: k.x, top: k.y, behavior: 'instant'});
  var de = document.documentElement;
  if (!held(window.scrollX, k.x, de.scrollWidth, de.clientWidth)
      || !held(window.scrollY, k.y, de.scrollHeight, de.clientHeight)) bad++;
  for (var i = 0; i < k.list.length; i++){
    var e = k.list[i][0];
    if (!e.isConnected) continue;
    e.scrollTo({left: k.list[i][2], top: k.list[i][1], behavior: 'instant'});
    n++;
    if (order.length < 64) order.push(String(e.id || e.localName));
  }
  for (var j = 0; j < k.list.length; j++){
    var f = k.list[j];
    if (!f[0].isConnected) continue;
    if (!held(f[0].scrollTop, f[1], f[0].scrollHeight, f[0].clientHeight)
        || !held(f[0].scrollLeft, f[2], f[0].scrollWidth, f[0].clientWidth)) bad++;
  }
  return JSON.stringify({ok: bad === 0, restored: n, bad: bad, order: order});
})()