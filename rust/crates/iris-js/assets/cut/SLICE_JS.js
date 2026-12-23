(async function (a, b) {
  const buf = new Uint8Array(await window.__iris_blob.slice(a, b).arrayBuffer());
  let s = ''; const step = 0x8000;
  for (let i = 0; i < buf.length; i += step) { s += String.fromCharCode.apply(null, buf.subarray(i, i + step)); }
  return btoa(s);
})(%d, %d)