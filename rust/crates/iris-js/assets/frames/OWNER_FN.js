
function () {
  /*@iris:own*/
  /*@iris:flatParent*/
  var el = this, doc = null;
  try { doc = el.contentDocument; } catch (e) { doc = null; }
  var faded = false;
  for (var a = el, n = 0; a && n < 1024; a = irisFlatParent(a), n++) {
    if (irisDom.type(a) === 1 && parseFloat(getComputedStyle(a).opacity) < 1) { faded = true; break; }
  }
  var src = irisDom.attr(el, 'src') || irisDom.attr(el, 'data') || '', abs = '';
  try { abs = src ? new URL(src, document.baseURI).href : ''; } catch (e) { abs = ''; }
  return JSON.stringify({tag: String(irisDom.local(el) || ''), same: !!doc, faded: faded,
                         src: abs || src, srcdoc: irisDom.has(el, 'srcdoc'),
                         sandbox: irisDom.has(el, 'sandbox')});
}
