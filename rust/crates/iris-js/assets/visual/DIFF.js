
async function(aData, bData, tol, wantDiff){
  async function load(d){
    const res = await fetch(d);
    return await createImageBitmap(await res.blob());
  }
  const A = await load(aData), B = await load(bData);
  if(A.width !== B.width || A.height !== B.height){
    return JSON.stringify({size_mismatch: true, width: B.width, height: B.height,
                           baseline_width: A.width, baseline_height: A.height});
  }
  const w = A.width, h = A.height;
  const ca = new OffscreenCanvas(w, h), cb = new OffscreenCanvas(w, h);
  const xa = ca.getContext("2d"), xb = cb.getContext("2d");
  xa.drawImage(A, 0, 0); xb.drawImage(B, 0, 0);
  const pa = xa.getImageData(0, 0, w, h).data;
  const pb = xb.getImageData(0, 0, w, h).data;
  let changed = 0, minX = w, minY = h, maxX = -1, maxY = -1;
  const out = wantDiff ? new OffscreenCanvas(w, h) : null;
  const xo = out ? out.getContext("2d") : null;
  const img = xo ? xo.createImageData(w, h) : null;
  for(let i = 0, p = 0; i < pa.length; i += 4, p++){
    const d = Math.max(Math.abs(pa[i] - pb[i]), Math.abs(pa[i+1] - pb[i+1]),
                       Math.abs(pa[i+2] - pb[i+2]), Math.abs(pa[i+3] - pb[i+3]));
    const bad = d > tol;
    if(bad){
      changed++;
      const x = p % w, y = (p / w) | 0;
      if(x < minX) minX = x; if(x > maxX) maxX = x;
      if(y < minY) minY = y; if(y > maxY) maxY = y;
    }
    if(img){
      img.data[i] = bad ? 255 : pb[i];
      img.data[i+1] = bad ? 0 : pb[i+1];
      img.data[i+2] = bad ? 0 : pb[i+2];
      img.data[i+3] = 255;
    }
  }
  let diffPng = null;
  if(out){
    xo.putImageData(img, 0, 0);
    const blob = await out.convertToBlob({type: "image/png"});
    const buf = new Uint8Array(await blob.arrayBuffer());
    let s = "";
    for(let i = 0; i < buf.length; i++) s += String.fromCharCode(buf[i]);
    diffPng = btoa(s);
  }
  return JSON.stringify({size_mismatch: false, width: w, height: h,
                         total: w * h, changed: changed,
                         bbox: maxX < 0 ? null : [minX, minY, maxX, maxY],
                         diff_png: diffPng});
}
