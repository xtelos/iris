
  var picked = null;
  if (__WANT_NTH__ === null){ if (hits.length === 1) picked = hits[0]; }
  else if (__WANT_NTH__ >= 0 && __WANT_NTH__ < hits.length){
    picked = hits[__WANT_NTH__];
  }
  out.matches = hits.length;
  out.candidates = found;
  out.still_present = null;
  out.now_addressable = null;
  out.still_visible = null;
  if (!hits.length){