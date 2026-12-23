(function(){ /*iris-keyboard-enum*/
  /*@iris:walkRoots*/
  /*@iris:cssHidden*/
  var WALK = __WALK__, LIMIT = __LIMIT__, MAXEX = __MAXEX__;
  var NATIVE = __NATIVE__, ACTION = __ACTION__, ANC = __ANC__, EDIT = __EDIT__, ROVING = __ROVING__;
  var P = Element.prototype;
  var matches = P.matches, closest = P.closest, getAttr = P.getAttribute, gbr = P.getBoundingClientRect;
  var localName = Object.getOwnPropertyDescriptor(P, 'localName').get;
  var textContent = Object.getOwnPropertyDescriptor(Node.prototype, 'textContent').get;
  var parentOf = Object.getOwnPropertyDescriptor(Node.prototype, 'parentElement').get;
  var rootNode = Node.prototype.getRootNode;
  var IMPLICIT = {a: 'link', button: 'button', select: 'combobox', textarea: 'textbox', summary: 'button'};
  var INPUT = {checkbox: 'checkbox', radio: 'radio', submit: 'button', button: 'button', reset: 'button',
               image: 'button', range: 'slider', number: 'spinbutton', search: 'searchbox'};
  function roleOf(el){
    var r = getAttr.call(el, 'role');
    if (r) return r.trim().split(/\s+/)[0].slice(0, 80);
    var t = localName.call(el);
    if (t === 'input') return INPUT[(getAttr.call(el, 'type') || '').toLowerCase()] || 'textbox';
    return IMPLICIT[t] || (getAttr.call(el, 'contenteditable') !== null ? 'textbox' : '');
  }
  function nameOf(el){
    var s = getAttr.call(el, 'aria-label') || '';
    if (!s) s = textContent.call(el) || '';
    if (!s.trim()) s = getAttr.call(el, 'value') || getAttr.call(el, 'title')
                       || getAttr.call(el, 'placeholder') || getAttr.call(el, 'alt') || '';
    return String(s).replace(/\s+/g, ' ').trim().slice(0, 200);
  }
  var cands = [], idx = new Map(), tabbable = [], negative = [], radios = new Map();
  var pointer = 0, examples = [], walked = 0, truncated = false, inertModal = 0;
  // A `cursor: pointer` element whose parent does not, that nothing Tab can reach contains or is, rendered and
  // larger than 1.5px. `own` is an element with a NEGATIVE tabindex: its tabindex does not make it reachable,
  // so only what holds it is asked, and an item of a roving widget (arrow keys reach it) is set aside.
  function countPointer(el, pcs, own){
    if (pcs.cursor !== 'pointer') return;
    var par = parentOf.call(el);
    if (par && getComputedStyle(par).cursor === 'pointer') return;
    if (own ? (par && closest.call(par, ANC)) : closest.call(el, ANC)) return;
    if (own && ROVING.indexOf(roleOf(el).toLowerCase()) >= 0) return;
    if (irisCssHidden(el)) return;
    var pr = gbr.call(el);
    if (!(pr.width > 1.5 && pr.height > 1.5) || !(parseFloat(pcs.opacity) > 0)) return;
    pointer++;
    if (examples.length < MAXEX) examples.push({role: roleOf(el), name: nameOf(el), tag: localName.call(el)});
  }
  // An open MODAL dialog makes everything outside it inert (no attribute says so): what Tab can reach is the
  // dialog's, and the rest of the page is not "tabbable" while it is open.
  var contains = Node.prototype.contains, modals = [];
  irisWalkRoots(document.documentElement, null, function(d){
    if (localName.call(d) === 'dialog' && matches.call(d, ':modal')) modals.push(d);
    return true;
  });
  function outsideModal(el){
    if (!modals.length) return false;
    for (var m = 0; m < modals.length; m++) if (contains.call(modals[m], el)) return false;
    return true;
  }
  irisWalkRoots(document.documentElement, null, function(el){
    if (++walked > WALK) { truncated = true; return false; }
    var tag = localName.call(el);
    if (tag === 'iframe' || tag === 'frame') return true;
    if (matches.call(el, NATIVE)) {
      if (cands.length >= LIMIT) { truncated = true; return false; }
      var i = cands.length;
      cands.push(el); idx.set(el, i);
      if (irisCssHidden(el)) return true;
      var cs = getComputedStyle(el), r = gbr.call(el);
      if (!(r.width > 0 && r.height > 0) || !(parseFloat(cs.opacity) > 0)) return true;
      if (r.width <= 1.5 || r.height <= 1.5) return true;
      if (matches.call(el, ':disabled') || closest.call(el, '[inert]')) return true;
      if (outsideModal(el)) { inertModal++; return true; }
      var ti = getAttr.call(el, 'tabindex'), n = ti === null ? NaN : parseInt(ti, 10);
      if (n < 0) {
        if (matches.call(el, ACTION)) negative.push(i);
        else if (!matches.call(el, EDIT)) countPointer(el, cs, true);
        return true;
      }
      var name = tag === 'input' && (getAttr.call(el, 'type') || '').toLowerCase() === 'radio'
                 ? getAttr.call(el, 'name') : null;
      if (!name) { tabbable.push(i); return true; }
      var owner = closest.call(el, 'form') || rootNode.call(el), byName = radios.get(owner);
      if (!byName) { byName = new Map(); radios.set(owner, byName); }
      var group = byName.get(name);
      if (!group) { group = []; byName.set(name, group); }
      group.push({i: i, checked: matches.call(el, ':checked')});
      return true;
    }
    countPointer(el, getComputedStyle(el), false);
    return true;
  });
  // A radio group is ONE tab stop: the checked radio, else the first.
  radios.forEach(function(byName){
    byName.forEach(function(group){
      var stop = group.filter(function(g){ return g.checked; })[0] || group[0];
      tabbable.push(stop.i);
    });
  });
  tabbable.sort(function(a, b){ return a - b; });
  window.__irisKbd = {cands: cands, idx: idx, prev: null, anchor: null};
  return JSON.stringify({n: cands.length, tabbable: tabbable, negative: negative, pointer_count: pointer,
                         pointer_examples: examples, walked: walked, truncated: truncated,
                         inert_modal: inertModal});
})()