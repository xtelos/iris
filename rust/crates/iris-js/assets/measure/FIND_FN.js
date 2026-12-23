
function (selector, limit) {
  var irisClosedList = Array.prototype.slice.call(arguments, 2);
  /*@iris:walkRoots*/
  var qsa = {9: Document.prototype.querySelectorAll, 11: DocumentFragment.prototype.querySelectorAll};
  var found = [], seen = new Set();
  irisWalkRoots(document, function (root) {
    var list = qsa[root.nodeType];
    if (!list) return true;
    var hits = list.call(root, selector);
    for (var i = 0; i < hits.length; i++) {
      if (seen.has(hits[i])) continue;
      seen.add(hits[i]); found.push(hits[i]);
      if (found.length > limit) return false;
    }
    return true;
  }, null);
  return found;
}
