(function(){
  /*@iris:walkRoots*/
  /*@iris:renderedText*/
  var nodes = 0;
  irisWalkRoots(document, function(root){
    nodes += root.querySelectorAll('*').length;
    return true;
  }, null);
  var own = document.body || document.documentElement;
  var text = own ? irisRenderedText(own, false, {mask: true}).join(' ').trim() : '';
  return JSON.stringify({url: location.href, text: text, nodes: nodes});
})()