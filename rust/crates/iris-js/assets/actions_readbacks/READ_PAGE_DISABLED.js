
function(){
  return JSON.stringify({disabled: ("disabled" in this) ? !!this.disabled : false});
}
