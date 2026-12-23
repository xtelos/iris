
async function(urls, tol, frac){
  async function load(d){
    const r = await fetch(d);
    return await createImageBitmap(await r.blob());
  }
  function pixels(bmp){
    const c = new OffscreenCanvas(bmp.width, bmp.height);
    const x = c.getContext("2d");
    x.drawImage(bmp, 0, 0);
    return x.getImageData(0, 0, bmp.width, bmp.height).data;
  }
  if (urls.length < 2) {
    return JSON.stringify({last_change: -1, compares: 0, mismatched: 0});
  }
  let compares = 0, mismatched = 0, lastChange = -1;
  let prev = null, prevW = 0, prevH = 0;
  for (let i = 0; i < urls.length; i++) {
    const m = await load(urls[i]);
    const p = pixels(m);
    const w = m.width, h = m.height;
    m.close();
    if (prev !== null) {
      // A SIZE MISMATCH IS NOT A COMPARISON, which is `recurrence`'s rule: two
      // frames of different dimensions cannot be the same picture, and
      // rescaling to compare turns a layout change into a small delta and loses
      // it. It IS a change though, so it moves the mount: a viewport that
      // resized mid-load is the app still settling.
      if (w !== prevW || h !== prevH) { mismatched++; lastChange = i; }
      else {
        compares++;
        let diff = 0;
        const px = p.length / 4;
        for (let k = 0; k < p.length; k += 4) {
          if (Math.abs(p[k] - prev[k]) > tol ||
              Math.abs(p[k+1] - prev[k+1]) > tol ||
              Math.abs(p[k+2] - prev[k+2]) > tol) { diff++; }
        }
        if (diff / px > frac) lastChange = i;
      }
    }
    prev = p; prevW = w; prevH = h;
  }
  return JSON.stringify({last_change: lastChange, compares: compares,
                         mismatched: mismatched});
}
