
function(){
  /*@iris:own*/
  /*@iris:secretField*/
  %s
  var v = nat("value"), c = nat("checked"), ro = nat("readOnly"), si = nat("selectedIndex"), ce = nat("isContentEditable");
  return JSON.stringify({
    credential_field: irisSecretField(this),
    tag: (irisDom.tag(this) || "").toLowerCase(),
    value: v ? v.v : null,
    editable_text: (ce && ce.v) ? (irisDom.text(this) || "") : null,
    checked: c ? !!c.v : null,
    readonly: !!((ro && ro.v) || irisDom.attr(this, "aria-readonly") === "true"),
    selectedIndex: si ? si.v : null
  });
}
