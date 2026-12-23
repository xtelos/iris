(function(kind){
  window.removeEventListener(kind, globalThis.irisHandlerListener, true);
  delete globalThis.irisHandlerListener;
  return globalThis.irisHandlerSet.size;
})(%s)