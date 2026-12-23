
new Promise(function (resolve) {
  const n = window.__iris.chunks.length;
  const b = window.__iris.chunks[%d];
  if (!b) { resolve({n: n, d: null, e: 0}); return; }
  const r = new FileReader();
  r.onload = function () { resolve({n: n, d: r.result.split(',')[1], e: 0}); };
  r.onerror = function () { resolve({n: n, d: null, e: 1}); };
  r.readAsDataURL(b);
});
