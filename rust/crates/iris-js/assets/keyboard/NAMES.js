(function(){ /*iris-keyboard-names*/
  var s = window.__irisKbd;
  if (!s) return JSON.stringify([]);
  var P = Element.prototype, getAttr = P.getAttribute;
  var localName = Object.getOwnPropertyDescriptor(P, 'localName').get;
  var textContent = Object.getOwnPropertyDescriptor(Node.prototype, 'textContent').get;
  var IMPLICIT = {a: 'link', button: 'button', select: 'combobox', textarea: 'textbox', summary: 'button'};
  var INPUT = {checkbox: 'checkbox', radio: 'radio', submit: 'button', button: 'button', reset: 'button',
               image: 'button', range: 'slider', number: 'spinbutton', search: 'searchbox'};
  var out = [], ids = __IDS__;
  for (var k = 0; k < ids.length; k++) {
    var el = s.cands[ids[k]];
    if (!el) continue;
    var r = getAttr.call(el, 'role'), t = localName.call(el), role;
    if (r) role = r.trim().split(/\s+/)[0].slice(0, 80);
    else if (t === 'input') role = INPUT[(getAttr.call(el, 'type') || '').toLowerCase()] || 'textbox';
    else role = IMPLICIT[t] || (getAttr.call(el, 'contenteditable') !== null ? 'textbox' : '');
    var nm = getAttr.call(el, 'aria-label') || '';
    if (!nm) nm = textContent.call(el) || '';
    if (!nm.trim()) nm = getAttr.call(el, 'value') || getAttr.call(el, 'title')
                         || getAttr.call(el, 'placeholder') || getAttr.call(el, 'alt') || '';
    out.push({i: ids[k], role: role, tag: t, name: String(nm).replace(/\s+/g, ' ').trim().slice(0, 200)});
  }
  return JSON.stringify(out);
})()