
function(){
  /*@iris:plainField*/
  %s
  var p = irisPlainField(this, true);
  var v = nat("value");
  return JSON.stringify({value: v ? String(v.v) : null, plain: !!(p && p.ok === true)});
}
