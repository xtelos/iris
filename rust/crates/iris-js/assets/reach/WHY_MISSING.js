
  var fixed = 0, present = 0, shown = 0, budget = %d;
  function why(root){
    irisWalkRoots(root, null, function(e){
      if (budget-- <= 0) return false;
      if (irisDescribe(e) !== __WANT_NAME__) return;
      if ((irisDom.text(e) || '').trim().slice(0, %d) !== __WANT_TEXT__) return;
      present++;
      if (addressable(e)) fixed++;
      if (!irisCssHidden(e)) shown++;
    });
  }
  why(document);
  out.still_present = present;
  out.now_addressable = fixed;
  out.still_visible = shown;