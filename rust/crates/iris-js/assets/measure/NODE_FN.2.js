
  var el = this;
  var E = Element.prototype, N = Node.prototype;
  function getter(proto, name) { return Object.getOwnPropertyDescriptor(proto, name).get; }
  var attr = E.getAttribute;
  function cut(s) { s = s == null ? null : String(s); return s !== null && s.length > cap ? s.slice(0, cap) : s; }
  var out = {};
  out.connected = getter(N, 'isConnected').call(el) === true;
  out.tag = cut(getter(E, 'localName').call(el));
  out.id = cut(attr.call(el, 'id'));
  out.cls = cut(attr.call(el, 'class'));
  var rects = E.getClientRects.call(el);
  var m = irisMeasure(el, rects, true);
  out.m = m;
  var box = E.getBoundingClientRect.call(el);
  out.bcr = [box.left, box.top, box.width, box.height];
  var cs = getComputedStyle(el);
  out.visible = irisBoxVisible(box, cs) && irisShows(el);
  out.vw = innerWidth; out.vh = innerHeight; out.sx = scrollX; out.sy = scrollY;
  out.dpr = devicePixelRatio;
  var styles = {}, unknown = [];
  for (var i = 0; i < props.length; i++) {
    var p = props[i], v = cs.getPropertyValue(p);
    if (v === '' && p.indexOf('--') !== 0 && !CSS.supports(p, 'initial')) { unknown.push(p); continue; }
    styles[p] = cut(v);
  }
  out.styles = styles; out.unknown = unknown;
  var holder = irisScrollParent(el);
  out.container = holder ? {tag: cut(getter(E, 'localName').call(holder)), left: irisDom.scrollLeft(holder),
                            top: irisDom.scrollTop(holder)} : null;
  return JSON.stringify(out);
}
