
  /*@iris:secretField*/
  /*@iris:rootOf*/
  function irisDoubtWords(text){
    var t = String(text || "").slice(0, 400).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();
    if (!t) return false;
    if (/digit|(^|[^a-z0-9])char|otp|(^|[^a-z0-9])code($|[^a-z0-9])|(^|[^a-z0-9])pin($|[^a-z0-9])|captcha|answer|secur|verif|recover|backup|2fa|mfa|log.?in|sign.?in|auth|account|(^|[^a-z0-9])card($|[^a-z0-9])|cvv|cvc|expir|ssn|social|iban|routing|passport|licen[sc]e|(^|[^a-z0-9])tax($|[^a-z0-9])|birth|(^|[^a-z0-9])dob($|[^a-z0-9])|maiden|secret|private|(^|[^a-z0-9])keys?($|[^a-z0-9])|token|pass|seed|mnemonic|phrase|memorable|credential|wallet|crypto|(^|[^a-z0-9])word($|[^a-z0-9])|(^|[^a-z0-9])api($|[^a-z0-9])|client.?id|user|usr|uname|e.?mail|(^|[^a-z0-9])mail($|[^a-z0-9])|phone|mobile|(^|[^a-z0-9])tel($|[^a-z0-9])|handle|identity|ident|pwd|passwd|restore/.test(t)) return true;
    return /@@FOREIGN@@/.test(t);
  }
  var IRIS_PLAIN_TOKENS = {search:1, query:1, q:1, find:1, filter:1, keyword:1, keywords:1, name:1, nickname:1, nick:1,
    fullname:1, firstname:1, lastname:1, given:1, family:1, surname:1, city:1, town:1, address:1, street:1, comment:1,
    comments:1, message:1, subject:1, title:1, note:1, notes:1, description:1, topic:1, bio:1, company:1, organization:1,
    organisation:1, tagline:1, headline:1};
  function irisPlainHint(text){
    var t = String(text || "").slice(0, 400).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();
    var tokens = t.split(/[^a-z0-9]+/);
    for (var i = 0; i < tokens.length; i++) if (tokens[i] && IRIS_PLAIN_TOKENS[tokens[i]] === 1) return true;
    return false;
  }
  function irisScanPasswords(root, depth){
    // true when the document under `root` holds a password input, or holds something this cannot look into (fail closed): an
    // open shadow root is entered at any depth (to 6), a SAME-ORIGIN frame is entered wherever it sits (in the light DOM or in a
    // shadow root) and its own frames and roots with it, and a frame whose document cannot be read, or is still loading, or a
    // nesting past the bound, or more than 20000 elements in one root, answers true.
    if (depth > 6) return true;
    if (root.querySelector('input[type="password" i]')) return true;
    var all = root.querySelectorAll('*');
    for (var i = 0; i < all.length && i < 20000; i++) {
      var el = all[i];
      var sr = irisRootOf(el);
      if (sr && irisScanPasswords(sr, depth + 1)) return true;
      var t = el.localName;
      if (t === 'iframe' || t === 'frame' || t === 'object' || t === 'embed') {
        var fd = null;
        try { fd = el.contentDocument; } catch (e) { fd = null; }
        if (!fd) return true;
        try { if (fd.readyState === 'loading') return true; } catch (e) { return true; }
        if (irisScanPasswords(fd, depth + 1)) return true;
      }
    }
    return all.length >= 20000;
  }
  function irisDocumentHasPassword(){
    var mem = irisPasswordMemory();
    if (mem.saw) return true;
    if (irisScanPasswords(document, 0)) { mem.saw = true; return true; }
    return false;
  }
  function irisPlainField(el, quick){
    // `quick` is the mid-typing re-read: the field's own tests only (the document was scanned before the first key).
    function no(why){ return {ok: false, why: why}; }
    try {
      var tag = (el.tagName || "").toLowerCase();
      var type = String(el.type || "").toLowerCase();
      if (tag !== "input" && tag !== "textarea") return no("not an input or a textarea");
      if (tag === "input" && !/^(text|search)$/.test(type)) return no("an input of type " + type);
      if (el.isContentEditable) return no("editable content");
      if (irisSecretField(el)) return no("a credential field");
      var ml = el.maxLength;
      if (typeof ml === "number" && ml >= 0 && ml <= 8) return no("a short box (maxlength " + ml + "), as a code or PIN is");
      var im = String((el.getAttribute && el.getAttribute("inputmode")) || "").toLowerCase();
      if (/^(numeric|decimal|tel)$/.test(im)) return no("a numeric keypad box");
      var pat = String((el.getAttribute && el.getAttribute("pattern")) || "");
      if (/^[\^\[\(\\]*(0-9|d)/.test(pat)) return no("a digits-only pattern");
      var names = [];
      ["aria-label", "placeholder", "name", "id", "title", "autocomplete"].forEach(function(a){
        names.push((el.getAttribute && el.getAttribute(a)) || "");
      });
      var attrs = el.attributes || [];
      for (var k = 0; k < attrs.length && k < 64; k++) {
        if (/^data-/i.test(attrs[k].name)) names.push(attrs[k].name.slice(5), String(attrs[k].value || "").slice(0, 100));
      }
      ((el.getAttribute && el.getAttribute("aria-labelledby")) || "").split(/\s+/).forEach(function(id){
        var n = id && document.getElementById(id);
        if (n) names.push(n.textContent || "");
      });
      var labels = el.labels || [];
      for (var i = 0; i < labels.length; i++) names.push(labels[i].textContent || "");
      for (var j = 0; j < names.length; j++) if (irisDoubtWords(names[j])) return no("a name that could be a credential's");
      var purpose = type === "search";
      for (var m = 0; m < names.length && !purpose; m++) purpose = irisPlainHint(names[m]);
      if (!purpose) return no("no plain purpose hint: an unknown purpose is shielded");
      if (quick === true) return {ok: true, why: "plain"};
      var root = el.getRootNode && el.getRootNode();
      if (el.ownerDocument !== document || (root && root !== document)) return no("not in the top document's light DOM");
      if (irisDocumentHasPassword()) return no("the page holds, or held, a password field or a frame iris cannot read");
      return {ok: true, why: "plain"};
    } catch (e) { return no("could not tell"); }
  }
