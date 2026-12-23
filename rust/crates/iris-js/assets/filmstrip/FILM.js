
async function(urls, tol, fracW, fracH, cols, wantSheet, labels, tileW){
  const fw = (fracW > 0 && fracW <= 1) ? fracW : 1;
  const fh = (fracH > 0 && fracH <= 1) ? fracH : 1;
  const readings = [];
  let prev = null, prevW = 0, prevH = 0;
  const tiles = [];
  for (let n = 0; n < urls.length; n++) {
    const res = await fetch(urls[n]);
    const bmp = await createImageBitmap(await res.blob());
    const w = Math.max(1, Math.round(bmp.width * fw));
    const h = Math.max(1, Math.round(bmp.height * fh));
    const c = new OffscreenCanvas(w, h);
    const x = c.getContext("2d");
    x.drawImage(bmp, 0, 0);
    const d = x.getImageData(0, 0, w, h).data;
    const counts = new Map();
    for (let i = 0; i < d.length; i += 4) {
      const k = (d[i] << 16) | (d[i+1] << 8) | d[i+2];
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    let best = 0, bestN = -1;
    for (const [k, cnt] of counts) { if (cnt > bestN) { bestN = cnt; best = k; } }
    const br = (best >> 16) & 255, bgc = (best >> 8) & 255, bb = best & 255;
    let ink = 0;
    for (let i = 0; i < d.length; i += 4) {
      if (Math.abs(d[i] - br) > tol || Math.abs(d[i+1] - bgc) > tol
          || Math.abs(d[i+2] - bb) > tol) ink++;
    }
    const total = (d.length / 4) || 1;
    // CHANGED AGAINST THE FRAME BEFORE IT, at iris's own channel tolerance.
    // null when there is nothing to compare against (the first frame) and null
    // when the two frames are not the same size, which is the same refusal
    // `visual.compare` makes: rescaling to compare is how a layout change
    // becomes a small delta and disappears.
    let changed = null;
    if (prev !== null) {
      if (w === prevW && h === prevH) {
        let n2 = 0;
        for (let i = 0; i < d.length; i += 4) {
          const diff = Math.max(Math.abs(d[i] - prev[i]),
                                Math.abs(d[i+1] - prev[i+1]),
                                Math.abs(d[i+2] - prev[i+2]),
                                Math.abs(d[i+3] - prev[i+3]));
          if (diff > tol) n2++;
        }
        changed = n2 / total;
      }
    }
    readings.push({ink: ink / total, changed: changed, w: w, h: h,
                   shot_w: bmp.width, shot_h: bmp.height,
                   bg: br + "," + bgc + "," + bb});
    prev = d; prevW = w; prevH = h;
    if (wantSheet) tiles.push(c);
  }
  let sheet = null, sheetW = 0, sheetH = 0, rows = 0;
  if (wantSheet && tiles.length) {
    const scale = Math.min(1, tileW / tiles[0].width);
    const tw = Math.max(1, Math.round(tiles[0].width * scale));
    const th = Math.max(1, Math.round(tiles[0].height * scale));
    const pad = 6, label = 18;
    rows = Math.ceil(tiles.length / cols);
    sheetW = cols * (tw + pad) + pad;
    sheetH = rows * (th + label + pad) + pad;
    const out = new OffscreenCanvas(sheetW, sheetH);
    const xo = out.getContext("2d");
    xo.fillStyle = "#111"; xo.fillRect(0, 0, sheetW, sheetH);
    xo.font = "12px monospace"; xo.textBaseline = "middle";
    for (let i = 0; i < tiles.length; i++) {
      const cx = pad + (i % cols) * (tw + pad);
      const cy = pad + Math.floor(i / cols) * (th + label + pad);
      xo.fillStyle = "#fff"; xo.fillRect(cx, cy, tw, th);
      xo.drawImage(tiles[i], 0, 0, tiles[i].width, tiles[i].height, cx, cy, tw, th);
      xo.fillStyle = "#111"; xo.fillRect(cx, cy + th, tw, label);
      xo.fillStyle = "#7fd1ff";
      xo.fillText(labels[i] || "", cx + 3, cy + th + label / 2);
    }
    const blob = await out.convertToBlob({type: "image/png"});
    const buf = new Uint8Array(await blob.arrayBuffer());
    let s = "";
    const CH = 8192;
    for (let i = 0; i < buf.length; i += CH) {
      s += String.fromCharCode.apply(null, buf.subarray(i, i + CH));
    }
    sheet = btoa(s);
  }
  return JSON.stringify({readings: readings, sheet: sheet, width: sheetW,
                         height: sheetH, columns: cols, rows: rows});
}
