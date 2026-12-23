
async function(dataUrl, tol, fracW, fracH){
  const res = await fetch(dataUrl);
  const bmp = await createImageBitmap(await res.blob());
  // CROPPED TO THE LAYOUT VIEWPORT, which excludes the scrollbar. Chrome paints
  // the scrollbar into the screenshot, and those pixels are not the app's:
  // measured on two files identical but for `overflow: hidden`, a page whose
  // content is injected into a never-revealed `opacity: 0` root answered
  // `fail:invisible` when it did not scroll and `pass` when it did, at ink
  // 0.001366 that was ENTIRELY the scrollbar thumb and arrows (~1400 px of
  // 1,024,000). Every real app page that overflows the viewport is that shape,
  // so the check was defeated by the commonest layout there is.
  // The crop arrives as a FRACTION of the screenshot rather than in CSS
  // pixels, so it is correct at any DPR without iris knowing what DPR the
  // capture was taken at. 0 or a non-finite value means "could not measure",
  // and then nothing is cropped, which is the old behaviour stated honestly
  // through `w` versus `shot_w`.
  const fw = (fracW > 0 && fracW <= 1) ? fracW : 1;
  const fh = (fracH > 0 && fracH <= 1) ? fracH : 1;
  const w = Math.max(1, Math.round(bmp.width * fw));
  const h = Math.max(1, Math.round(bmp.height * fh));
  const c = new OffscreenCanvas(w, h);
  const x = c.getContext("2d");
  x.drawImage(bmp, 0, 0);
  const d = x.getImageData(0, 0, w, h).data;
  // Modal colour by exact 24-bit key. A screenshot's background is flat, so the
  // mode is the background whenever there is one; on a photograph it is simply
  // the commonest colour and `ink` then reads near 1, which is the honest
  // answer for a page that is all picture.
  const counts = new Map();
  for (let i = 0; i < d.length; i += 4) {
    const k = (d[i] << 16) | (d[i+1] << 8) | d[i+2];
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  let best = 0, bestN = -1;
  for (const [k, n] of counts) { if (n > bestN) { bestN = n; best = k; } }
  const br = (best >> 16) & 255, bg = (best >> 8) & 255, bb = best & 255;
  let ink = 0;
  for (let i = 0; i < d.length; i += 4) {
    if (Math.abs(d[i] - br) > tol || Math.abs(d[i+1] - bg) > tol
        || Math.abs(d[i+2] - bb) > tol) ink++;
  }
  const total = (d.length / 4) || 1;
  return JSON.stringify({w: w, h: h, shot_w: bmp.width, shot_h: bmp.height,
                         bg: br + "," + bg + "," + bb,
                         bg_fraction: bestN / total, ink: ink / total});
}
