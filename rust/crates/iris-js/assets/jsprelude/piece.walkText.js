
  /*@iris:own*/
  function irisWalkText(root, onText){
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null), node;
    while ((node = walker.nextNode())) {
      if (onText(node) === false) return false;
    }
    return true;
  }
