
  /*@iris:own*/
  /*@iris:rootOf*/
  function irisDeepFromPoint(x, y){
    var top = document.elementFromPoint(x, y);
    var guard = 0;
    while(top && irisRootOf(top) && guard++ < 32){
      var inner = irisRootOf(top).elementFromPoint(x, y);
      if(!inner || inner === top) break;
      top = inner;
    }
    return top;
  }
