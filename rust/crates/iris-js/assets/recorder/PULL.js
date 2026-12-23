
new Promise(function (resolve) {
  const b = window.__iris.chunks[%d];
  if (!b) { resolve(null); return; }
  const r = new FileReader();
  r.onload = function () { resolve(r.result.split(',')[1]); };
  r.onerror = function () { resolve(null); };
  r.readAsDataURL(b);
});
