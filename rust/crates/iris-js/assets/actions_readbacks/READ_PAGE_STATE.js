
function(){
  return JSON.stringify({value: ("value" in this) ? this.value : null,
                         checked: ("checked" in this) ? !!this.checked : null});
}
