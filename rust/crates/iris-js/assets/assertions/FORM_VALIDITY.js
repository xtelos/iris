(function(){
  /*@iris:walkRoots*/
  // FORMS IN OPEN SHADOW ROOTS COUNT (P6-07): a page whose only invalid form lives in a web
  // component used to read "all forms valid" (or "no form on this page") off the light DOM alone.
  var forms = [];
  irisWalkRoots(document, function(root){
    var found = root.querySelectorAll("form");
    for(var f = 0; f < found.length; f++) forms.push(found[f]);
    return true;
  }, null);
  // THE PROTOTYPE'S METHODS, NOT THE FORM'S (P6-13 review, security HIGH). A `<form>` answers its
  // controls by name BEFORE its own methods, in every world: with `<input type=hidden
  // name=checkValidity>` in it `form.checkValidity` is that input, the call threw, the empty catch
  // kept `ok = true`, and an invalid form read "valid" off markup alone. And a validity that cannot
  // be asked is UNREAD, never valid: it is counted apart and the caller refuses to say "valid".
  var out = {forms: forms.length, invalid: [], valid: 0, unread: 0};
  var check = HTMLFormElement.prototype.checkValidity, within = Element.prototype.querySelectorAll;
  var attr = Element.prototype.getAttribute;
  for(var i = 0; i < forms.length; i++){
    var ok;
    try { ok = check.call(forms[i]); } catch(e) { ok = null; }
    if(ok === null || typeof ok !== "boolean"){ out.unread++; continue; }
    if(ok){ out.valid++; continue; }
    var bad = within.call(forms[i], ":invalid");
    var names = [];
    for(var j = 0; j < bad.length && j < 5; j++){
      var el = bad[j];
      names.push((attr.call(el, "aria-label") || el.name || el.id
                  || el.tagName.toLowerCase())
                 + (el.validationMessage ? ": " + el.validationMessage : ""));
    }
    out.invalid.push({form: i, fields: names});
  }
  return JSON.stringify(out);
})()