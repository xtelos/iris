(function(){
  /*@iris:renderedText*/
  // THE WALK IS `irisRenderedText` (P6-34), shared with `not_blank` and the locator read: it
  // walks the flat tree, into open shadow roots (P6-07) and through slots, in the order the page
  // paints, and judges every text node by `irisShows` of its parent ELEMENT, asked once per
  // parent: an element's own answer does not decide its descendants (a visible child of a
  // visibility:hidden parent, a fixed child of a clipper), and a branch under `display:none`
  // answers false for itself, so no pruning is needed. A bare SVG document has no body: its root
  // stands in.
  // A credential field's text is masked to bullets (P6-34 round 1): the page paints dots, and
  // a match against the real characters would be a way to read a password out of it.
  return irisRenderedText(document.body || document.documentElement, false,
                          {mask: true}).join(" ");
})()