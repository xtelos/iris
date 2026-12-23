
  function irisBoxVisible(r, cs){
    return r.width > 0 && r.height > 0 && cs.display !== "none"
           && cs.visibility !== "hidden" && parseFloat(cs.opacity) > 0;
  }
