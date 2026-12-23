
function(){
  var el = this;
  var tag = (el.tagName || "").toLowerCase();
  var root = el.getRootNode ? el.getRootNode() : null;
  var shadow = (root && root.nodeType === 11 && root.host) ? (root.mode || "open") : null;
  return JSON.stringify({
    file: tag === "input" && el.type === "file",
    disabled: !!(el.matches && el.matches(":disabled")),
    multiple: !!el.multiple,
    directory: !!(el.webkitdirectory),
    shadow: shadow
  });
}
