var self = this;
  function nat(name){
    for (var p = Object.getPrototypeOf(self); p && p !== Object.prototype; p = Object.getPrototypeOf(p)){
      var d = Object.getOwnPropertyDescriptor(p, name);
      if (d) return {v: d.get ? d.get.call(self) : d.value};
    }
    return null;
  }