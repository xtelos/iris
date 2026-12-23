
function(){
  /*@iris:own*/
  %s
  var el = this, d = nat("disabled");
  var disabled = !!irisDom.matches(el, ":disabled") || !!(d && d.v)
                 || irisDom.attr(el, "aria-disabled") === "true";
  return JSON.stringify({disabled: disabled, native: !!d});
}
