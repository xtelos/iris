
  /*@iris:own*/
  function irisCssHidden(el){
    return irisDom.vis(el, {checkVisibilityCSS: true}) === false;
  }
