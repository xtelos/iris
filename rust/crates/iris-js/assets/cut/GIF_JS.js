(function (cfg) {
  const S = window.__iris_gif = {state: 'running', done: 0, total: cfg.n, error: null, size: 0, stalls: 0,
                                 fmt_quantize: {}, fmt_apply: {}, palette_max: 0, palette_min: 1e9,
                                 encode_ms: 0, draw_ms: 0};
  function rec(table, f) { const k = String(f); table[k] = (table[k] || 0) + 1; }
  (async function () {
    try {
      const E = window.__iris_gifenc, v = window.__iris_v, W = cfg.w, H = cfg.h;
      if (!E || typeof E.GIFEncoder !== 'function' || typeof E.quantize !== 'function' ||
          typeof E.applyPalette !== 'function') { throw new Error('the encoder did not load'); }
      const quantize = function (px, n, o) { rec(S.fmt_quantize, o ? o.format : undefined); return E.quantize(px, n, o); };
      const applyPalette = function (px, p, f) { rec(S.fmt_apply, f); return E.applyPalette(px, p, f); };
      const c = document.createElement('canvas'); c.width = W; c.height = H; document.body.appendChild(c);
      const g = c.getContext('2d', {willReadFrequently: true, alpha: false});
      g.imageSmoothingEnabled = true; g.imageSmoothingQuality = 'high';
      const gif = E.GIFEncoder();
      v.pause();
      for (let i = 0; i < cfg.n; i++) {
        const t = Math.max(0, Math.min(i * cfg.step, cfg.dur - 0.05));
        v.currentTime = t;
        await new Promise(function (r) { v.onseeked = r; setTimeout(r, 5000); });
        for (let k = 0; k < 60 && (v.seeking || Math.abs(v.currentTime - t) > 0.1); k++) {
          await new Promise(function (r) { requestAnimationFrame(r); });
        }
        if (v.seeking || Math.abs(v.currentTime - t) > 0.1) { S.stalls += 1; }
        await new Promise(function (r) { requestAnimationFrame(function () { requestAnimationFrame(r); }); });
        const d0 = performance.now();
        g.drawImage(v, 0, 0, W, H);
        const px = g.getImageData(0, 0, W, H).data;
        const e0 = performance.now();
        const palette = quantize(px, cfg.colours, {format: cfg.format});
        const index = applyPalette(px, palette, cfg.format);
        gif.writeFrame(index, W, H, {palette: palette, delay: cfg.delay_ms});
        const e1 = performance.now();
        S.draw_ms += e0 - d0; S.encode_ms += e1 - e0;
        S.palette_max = Math.max(S.palette_max, palette.length); S.palette_min = Math.min(S.palette_min, palette.length);
        S.done = i + 1;
      }
      gif.finish();
      const bytes = gif.bytes();
      window.__iris_blob = new Blob([bytes], {type: 'image/gif'});
      S.size = bytes.length;
      S.state = 'done';
    } catch (e) {
      S.state = 'failed'; S.error = String(e && e.message ? e.message : e);
    }
  })();
  return 'started';
})(%s)