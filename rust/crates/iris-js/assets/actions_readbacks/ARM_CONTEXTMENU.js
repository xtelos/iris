
function(){
  var w = window;
  w.__iris_ctx = {fired: false, prevented: null};
  var h = function(ev){
    // A TRUSTED EVENT ONLY (P6-13 review), as the receipt's listener requires: a page that swallows
    // the real `contextmenu` and dispatches a prevented one of its own during the press would
    // otherwise arm this, and the step read `acted` with "native menu suppressed" about an event
    // iris never caused.
    if(!ev.isTrusted) return;
    w.removeEventListener("contextmenu", h, true);
    w.__iris_ctx.fired = true;
    // Read defaultPrevented on the NEXT task: a capture-phase listener runs
    // before the app's, so reading it here would always say false.
    setTimeout(function(){ w.__iris_ctx.prevented = ev.defaultPrevented; }, 0);
  };
  w.addEventListener("contextmenu", h, true);
  return JSON.stringify({armed: true});
}
