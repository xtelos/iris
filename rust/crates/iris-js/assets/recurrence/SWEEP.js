
async function(urls, tol, bases, maxLag){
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
  const held = new Map();
  for (const b of bases) {
    if (b < urls.length) {
      const m = await load(urls[b]);
      held.set(b, pixels(m));
      m.close();
    }
  }
  const matches = [];
  const skipped = [];
  let compares = 0;
  for (let i = 0; i < urls.length; i++) {
    let need = false;
    for (const b of bases) { if (i > b && i - b <= maxLag) need = true; }
    if (!need) continue;
    const m = await load(urls[i]);
    const p = pixels(m);
    m.close();
    for (const b of bases) {
      if (i <= b || i - b > maxLag) continue;
      const q = held.get(b);
      // A SIZE MISMATCH IS NOT A MATCH AND NOT A COMPARISON. Two frames of
      // different dimensions cannot be the same picture, and rescaling to
      // compare is what `visual.compare` refuses for the same reason: a layout
      // change becomes a small delta and disappears.
      //
      // AND IT IS RECORDED RATHER THAN SKIPPED IN SILENCE. The caller's
      // neighbour test asks "was this lag compared and did it fail to match",
      // and it works that out from arithmetic; a pair dropped here would read
      // as a compared non-match, which is exactly the input needed to mint a
      // period that is not there.
      if (!q || q.length !== p.length) { skipped.push([b, i - b]); continue; }
      compares++;
      let same = true;
      for (let k = 0; k < p.length; k += 4) {
        const d = Math.max(Math.abs(p[k] - q[k]), Math.abs(p[k+1] - q[k+1]),
                           Math.abs(p[k+2] - q[k+2]), Math.abs(p[k+3] - q[k+3]));
        if (d > tol) { same = false; break; }
      }
      if (same) matches.push({base: b, lag: i - b, index: i});
    }
  }
  return JSON.stringify({matches: matches, skipped: skipped,
                         compares: compares, frames: urls.length});
}
