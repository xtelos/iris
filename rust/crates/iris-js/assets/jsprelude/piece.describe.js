
  /*@iris:own*/
  function irisDescribe(el){
    if(!el) return null;
    var s = irisDom.tag(el).toLowerCase();
    var id = irisDom.id(el), cn = irisDom.cls(el);
    if(id) s += '#' + id;
    else if(cn && typeof cn === 'string'){
      var c = cn.trim().split(/\s+/)[0];
      if(c) s += '.' + c;
    }
    return s;
  }
