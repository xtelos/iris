
function(name){
  var w = (this && this.ownerDocument && this.ownerDocument.defaultView) || window;
  var key = Symbol.for(name);
  var off = w[key];
  if (typeof off === "function") off();
  try { delete w[key]; } catch (e) {}
  return JSON.stringify({disarmed: true});
}
