
  var out = {m: [], vw: innerWidth, vh: innerHeight, sx: scrollX, sy: scrollY,
             dpr: devicePixelRatio, stopped: false};
  var BULLET = '\u2022';
  function collapse(s) {
    if (!/[\t\n\r\f]|  /.test(s)) return {s: s, at: null};
    var o = [], at = [], prev = false;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i), ws = c === 32 || c === 9 || c === 10 || c === 13 || c === 12;
      if (ws) { if (prev) continue; o.push(' '); at.push(i); prev = true; }
      else { o.push(s.charAt(i)); at.push(i); prev = false; }
    }
    return {s: o.join(''), at: at};
  }
  var want = collapse(needle).s;
  if (!want.trim()) { out.empty = true; return out; }
  var bullets = /^\u2022+$/.test(want);
  var states = new Map();
  function stateOf(parent) {
    var st = states.get(parent);
    if (st) return st;
    var holder = irisClosest(parent, '[autocomplete]');
    var cs = getComputedStyle(parent);
    st = {shown: irisShows(parent),
          secret: irisSecretField(parent) || !!(holder && irisSecretField(holder)),
          raw: /^(pre|break-spaces|preserve)/.test(cs.whiteSpaceCollapse || cs.whiteSpace || '')};
    states.set(parent, st);
    return st;
  }
  var nodes = 0, tries = 0;
  irisWalkRoots(document, function (root) {
    return irisWalkText(root, function (node) {
      if (++nodes > nodesMax) { out.stopped = true; out.why = 'nodes'; return false; }
      var data = node.data, parent = node.parentElement || (node.parentNode && node.parentNode.host);
      if (!parent || !data.trim()) return true;
      if (!bullets && data.indexOf(needle) === -1 && collapse(data).s.indexOf(want) === -1) return true;
      var st = stateOf(parent);
      if (!st.shown) return true;
      if (st.secret) data = new Array(data.length + 1).join(BULLET);
      var nd = needle, map = null, text = data, at = 0, i;
      if (!st.raw) { var c = collapse(data); text = c.s; map = c.at; nd = want; }
      while ((i = text.indexOf(nd, at)) !== -1) {
        if (++tries > triesMax) { out.stopped = true; out.why = 'tries'; return false; }
        var range = document.createRange();
        range.setStart(node, map ? map[i] : i);
        range.setEnd(node, map ? map[i + nd.length - 1] + 1 : i + nd.length);
        var meas = irisMeasure(parent, range.getClientRects(), false);
        if (meas.n > 0) {
          out.m.push(meas);
          if (out.m.length >= matchesMax) { out.capped = true; return false; }
        }
        at = i + nd.length;
      }
      return true;
    });
  });
  return out;
  }
