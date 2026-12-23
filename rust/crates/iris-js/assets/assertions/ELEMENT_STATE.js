
function(){
  /*@iris:boxVisible*/
  /*@iris:shows*/
  /*@iris:secretField*/
  var r = this.getBoundingClientRect();
  var cs = getComputedStyle(this);
  var visible = irisBoxVisible(r, cs) && irisShows(this);
  return JSON.stringify({
    credential_field: irisSecretField(this),
    visible: visible,
    value: ("value" in this) ? this.value : null
  });
}
