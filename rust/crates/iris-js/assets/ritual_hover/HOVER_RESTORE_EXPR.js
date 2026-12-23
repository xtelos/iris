(function () {
  var reg = window[Symbol.for('iris.hover.visit')], s = reg && reg.saved;
  if (!s) return 'none';
  reg.saved = null;
  for (var i = s.list.length - 1; i >= 0; i--) {
    try { Element.prototype.scrollTo.call(s.list[i][0], {left: s.list[i][1], top: s.list[i][2], behavior: 'instant'}); }
    catch (e) {}
  }
  try { window.scrollTo({left: s.x, top: s.y, behavior: 'instant'}); } catch (e) {}
  return 'ok';
})()