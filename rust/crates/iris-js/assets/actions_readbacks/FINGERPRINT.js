(function(){
  /*@iris:walkRoots*/
  // OPEN SHADOW ROOTS ARE PART OF IT (P6-07): an act whose only effect is inside a web component
  // changed nothing the light DOM could show, and read as no effect.
  var nodes = 0, len = 0;
  irisWalkRoots(document, function(root){
    nodes += root.querySelectorAll('*').length;
    var own = root === document ? (document.body || document.documentElement) : root;
    len += ((own && own.textContent) || '').length;
    return true;
  }, null);
  return JSON.stringify([location.href, document.title, nodes, len]);
})()