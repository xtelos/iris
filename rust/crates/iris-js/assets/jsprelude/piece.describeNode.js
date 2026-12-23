
  /*@iris:own*/
  function irisDescribeNode(n){
    if(!n) return null;
    var tn = irisDom.tag(n), id = irisDom.id(n), cl = irisDom.classList(n);
    var s = tn ? tn.toLowerCase() : String(irisDom.nodeName(n));
    if(id) s += "#" + id;
    else if(cl && cl.length) s += "." + cl[0];
    return s;
  }
