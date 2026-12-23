
  /*@iris:own*/
  function irisPasswordMemory(){
    var g = (typeof globalThis !== "undefined") ? globalThis : window;
    if (!g.__irisWasPw) {
      try { Object.defineProperty(g, "__irisWasPw", {value: {set: new WeakSet(), at: -1e9}, enumerable: false}); }
      catch (e) { g.__irisWasPw = {set: new WeakSet(), at: -1e9}; }
    }
    return g.__irisWasPw;
  }
  function irisNotePasswords(){
    try {
      var mem = irisPasswordMemory();
      var now = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
      if (now - mem.at < 100) return mem.set;
      mem.at = now;
      var all = document.querySelectorAll('input[type="password" i]');
      for (var i = 0; i < all.length; i++) mem.set.add(all[i]);
      // P6-32 S4: the DOCUMENT has held a password input (`irisDocumentHasPassword`'s flag), whatever the app does with it next
      // (a sign-in step that removes the field is still a sign-in page, and a plain box beside it is not released).
      if (all.length) mem.saw = true;
      return mem.set;
    } catch (e) { return null; }
  }
  function irisCredentialWords(text){
    // camelCase and the separators are split, then the vocabulary is asked of the lower-cased words.
    var t = String(text || "").slice(0, 400).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();
    if (!t) return false;
    if (/password|passwd|passphrase|passcode|pwd|credential|bearer|apikey/.test(t)) return true;
    if (/(^|[^a-z0-9])(pass|pin|otp|hotp|totp|2fa|mfa|cvv2?|cvc2?|csc|ssn|secrets?|tokens?)($|[^a-z0-9])/.test(t)) return true;
    if (/(^|[^a-z0-9])(api|private|secret|access|license|licence|ssh|encryption|auth|signing)[^a-z0-9]?key/.test(t)) return true;
    if (/(card|credit|debit)[^a-z0-9]*(number|num|no)($|[^a-z0-9])/.test(t)) return true;
    if (/(security|verification|verify|recovery|backup|auth|authentication|access|login|sms|confirmation|one[^a-z0-9]?time)[^a-z0-9]*(code|password|pass)/.test(t)) return true;
    return /social[^a-z0-9]*security/.test(t);
  }
  function irisEditable(el, tag, type){
    if (tag === "textarea") return true;
    if (tag === "input") return !/^(button|submit|reset|image|checkbox|radio|file|range|color|hidden)$/.test(type);
    var role = (el.getAttribute && el.getAttribute("role")) || "";
    return !!(el.isContentEditable || /^(textbox|searchbox)$/i.test(role));
  }
  function irisSecretField(el){
    // A FORM IS NEVER A CREDENTIAL FIELD, and it is asked in a way no control name can shadow:
    // `Object.prototype.toString` reads the interface's own tag, which a named control cannot
    // set (the string keys of `form[name]` are not a symbol), and it holds across a frame's realm
    // where `instanceof` does not. Everything else that throws below is "could not tell", and
    // that is WITHHELD (P6-13 review): a catch that said `false` read an unreadable field as an
    // ordinary one and let its value into a step.
    if (Object.prototype.toString.call(el) === "[object HTMLFormElement]") return false;
    try {
      var tag = (el.tagName || "").toLowerCase();
      var type = String(el.type || "").toLowerCase();
      var mem = irisNotePasswords();
      if (tag === "input" && type === "password") { if (mem) mem.add(el); return true; }
      if (mem && mem.has(el)) return true;
      var cs = getComputedStyle(el);
      var ts = cs && (cs.webkitTextSecurity || cs.getPropertyValue("-webkit-text-security"));
      var masked = !!(ts && ts !== "none");
      if (masked) return true;
      var ac = (el.getAttribute && el.getAttribute("autocomplete")) || "";
      if (/(^|\s)(current-password|one-time-code|cc-number|cc-csc)(\s|$)/i.test(ac)) return true;
      if (!irisEditable(el, tag, type)) return false;
      var names = [ac.replace(/new-password/ig, "")];     // new-password alone is the anti-autofill trick (City)
      ["aria-label", "placeholder", "name", "id", "title"].forEach(function(a){
        names.push(el.getAttribute(a) || "");
      });
      var attrs = el.attributes || [];
      for (var k = 0; k < attrs.length && k < 64; k++) {
        if (/^data-/i.test(attrs[k].name)) names.push(attrs[k].name.slice(5), String(attrs[k].value || "").slice(0, 100));
      }
      var ids = (el.getAttribute("aria-labelledby") || "").split(/\s+/);
      ids.forEach(function(id){
        var n = id && document.getElementById(id);
        if (n) names.push(n.textContent || "");
      });
      var labels = el.labels || [];
      for (var i = 0; i < labels.length; i++) names.push(labels[i].textContent || "");
      for (var j = 0; j < names.length; j++) if (irisCredentialWords(names[j])) return true;
      return false;
    } catch (e) { return true; }
  }
