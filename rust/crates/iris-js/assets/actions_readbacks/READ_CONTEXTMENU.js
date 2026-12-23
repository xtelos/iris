
function(){
  var c = window.__iris_ctx || {};
  return JSON.stringify({fired: !!c.fired, prevented: c.prevented});
}
