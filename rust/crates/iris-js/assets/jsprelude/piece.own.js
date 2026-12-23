
  var irisDom = (function irisDomBuild(){
    var E = Element.prototype, N = Node.prototype, D = Document.prototype;
    function get(proto, name){
      var d = Object.getOwnPropertyDescriptor(proto, name);
      return d && d.get;
    }
    function lax(g){
      // A MISSING DESCRIPTOR IS "COULD NOT LOOK", AT BUILD TIME: without this, `lax(undefined)` answered undefined for every
      // node for the rest of the probe (the TypeError was swallowed per call), and a probe read "nothing there".
      if (typeof g !== 'function') throw new TypeError('irisDom: a DOM accessor is missing');
      return function(n){ try { return g.call(n); } catch (e) { return undefined; } };
    }
    var gbr = E.getBoundingClientRect, gcr = E.getClientRects, gattr = E.getAttribute, hattr = E.hasAttribute,
        mat = E.matches, cvis = E.checkVisibility, sinto = E.scrollIntoView, sto = E.scrollTo, contains = N.contains,
        rootNode = N.getRootNode;
    var qsaBy = {1: E.querySelectorAll, 9: D.querySelectorAll, 11: DocumentFragment.prototype.querySelectorAll};
    var gType = get(N, 'nodeType'), gKids = get(N, 'childNodes'), gParentEl = get(N, 'parentElement'),
        gParentNode = get(N, 'parentNode'), gText = get(N, 'textContent'), gHost = get(ShadowRoot.prototype, 'host'),
        gConnected = get(N, 'isConnected');
    var scrollTop = Object.getOwnPropertyDescriptor(E, 'scrollTop'), scrollLeft = Object.getOwnPropertyDescriptor(E, 'scrollLeft');
    var own = {
      rect: function(el){ return gbr.call(el); },
      rects: function(el){ return gcr.call(el); },
      attr: function(el, name){ return gattr.call(el, name); },
      has: function(el, name){ return hattr.call(el, name); },
      matches: function(el, sel){ return mat.call(el, sel); },
      qsa: function(root, sel){ return qsaBy[gType.call(root)].call(root, sel); },
      vis: function(el, opts){ return cvis ? cvis.call(el, opts) : undefined; },
      scrollInto: function(el, opts){ return sinto.call(el, opts); },
      scrollTo: function(el, opts){ return sto.call(el, opts); },
      connected: function(n){ return gConnected.call(n); },
      contains: function(a, b){ return contains.call(a, b); },
      rootNode: function(n){ return rootNode.call(n); },
      type: function(n){ return gType.call(n); },
      kids: function(n){ return gKids.call(n); },
      parentEl: function(n){ return gParentEl.call(n); },
      parentNode: function(n){ return gParentNode.call(n); },
      text: function(n){ return gText.call(n); },
      host: lax(gHost),
      setScroll: function(el, top, left){ scrollTop.set.call(el, top); scrollLeft.set.call(el, left); }
    };
    [['tag', 'tagName'], ['local', 'localName'], ['ns', 'namespaceURI'], ['id', 'id'],
     ['classList', 'classList'], ['children', 'children'], ['prevSib', 'previousElementSibling'], ['shadow', 'shadowRoot'], ['clientLeft', 'clientLeft'],
     ['clientTop', 'clientTop'], ['clientWidth', 'clientWidth'], ['clientHeight', 'clientHeight'],
     ['scrollTop', 'scrollTop'], ['scrollLeft', 'scrollLeft'], ['scrollWidth', 'scrollWidth'],
     ['scrollHeight', 'scrollHeight']].forEach(function(k){ own[k[0]] = lax(get(E, k[1])); });
    // `className` is the STRING on an HTML element and an SVGAnimatedString on an SVG one, and `describe` leans
    // on the difference (it names `path`, `describeNode` names `path.icon`), so the SVG interface's own getter is asked for an SVG element.
    var clsOfEl = lax(get(E, 'className')), clsOfSvg = lax(get(SVGElement.prototype, 'className'));
    own.cls = function(el){ return el instanceof SVGElement ? clsOfSvg(el) : clsOfEl(el); };
    own.nodeName = lax(get(N, 'nodeName'));
    var slotOfEl = lax(get(E, 'assignedSlot')), slotOfText = lax(get(Text.prototype, 'assignedSlot'));
    own.slot = function(n){ return gType.call(n) === 3 ? slotOfText(n) : slotOfEl(n); };
    [['offsetWidth', 'offsetWidth'], ['offsetHeight', 'offsetHeight']].forEach(function(k){
      own[k[0]] = lax(get(HTMLElement.prototype, k[1]));
    });
    return own;
  })();
