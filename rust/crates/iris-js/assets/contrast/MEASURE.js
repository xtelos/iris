
async function(dataUrl, nodes, flatFraction, cropW, cropH, tol, inkMin){
  var res = await fetch(dataUrl);
  var bmp = await createImageBitmap(await res.blob());
  // THE CAPTURE IS `innerWidth` WIDE, NOT `clientWidth`, because chrome paints
  // the scrollbar into it. Scaling rects by `bmp.width / clientWidth` therefore
  // MULTIPLIES every coordinate by innerWidth/clientWidth when the correct
  // transform at DPR 1 is the identity: measured on iris's own default 1280x800
  // window, `clientWidth` is 1265 against a 1280 shot, and a right-aligned pill
  // was read against the SCROLLBAR at `bg: 139,139,139`, reporting 2.76:1 for
  // text that is genuinely 5.32:1. The displacement grows toward the far edge
  // and runs in both directions, so it can turn a failure into a pass too.
  var sx = cropW > 0 ? bmp.width / cropW : 1;
  var sy = cropH > 0 ? bmp.height / cropH : 1;
  var c = new OffscreenCanvas(bmp.width, bmp.height);
  var x = c.getContext("2d", {willReadFrequently: true});
  x.drawImage(bmp, 0, 0);
  function lum(r, g, b){
    var v = [r, g, b].map(function(ch){
      ch = ch / 255;
      return ch <= 0.03928 ? ch / 12.92 : Math.pow((ch + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
  }
  function ratio(a, b){
    var l1 = lum(a[0], a[1], a[2]), l2 = lum(b[0], b[1], b[2]);
    var hi = Math.max(l1, l2), lo = Math.min(l1, l2);
    return (hi + 0.05) / (lo + 0.05);
  }
  function rgb(a){ return "rgb(" + a.join(", ") + ")"; }
  var out = [];
  for(var i = 0; i < nodes.length; i++){
    var nd = nodes[i];
    var rx = Math.round(nd.rect[0] * sx), ry = Math.round(nd.rect[1] * sy);
    var rw = Math.max(1, Math.round(nd.rect[2] * sx));
    var rh = Math.max(1, Math.round(nd.rect[3] * sy));
    if(rx >= bmp.width || ry >= bmp.height){
      out.push({why: "outside the capture"}); continue;
    }
    rw = Math.min(rw, bmp.width - rx); rh = Math.min(rh, bmp.height - ry);
    var d = x.getImageData(rx, ry, rw, rh).data;
    var total = d.length / 4;
    if(!total){ out.push({why: "no pixels"}); continue; }
    var tc = nd.rgb;
    // THE BACKDROP IS THE MODAL COLOUR OF THE WHOLE REGION. Text close to its own backdrop used to
    // delete the backdrop (everything within 32 of the text's colour was excluded before the vote),
    // so near-invisible text was refused outright and a minority region (a badge) could win the
    // vote over it. The exclusion is kept ONLY for the case it was written for: when the modal
    // colour of the whole region IS the text's own (dense or bold text making itself the backdrop,
    // within 3 per channel, which is an exact solid fill and not antialiasing).
    var counts = new Map();
    for(var p = 0; p < d.length; p += 4){
      var k = (d[p] << 16) | (d[p+1] << 8) | d[p+2];
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    var best = 0, bestN = -1;
    for(var e of counts){ if(e[1] > bestN){ bestN = e[1]; best = e[0]; } }
    var bg = [(best >> 16) & 255, (best >> 8) & 255, best & 255];
    if(Math.abs(bg[0] - tc[0]) <= 3 && Math.abs(bg[1] - tc[1]) <= 3 && Math.abs(bg[2] - tc[2]) <= 3){
      counts = new Map();
      var kept = 0;
      for(var p2 = 0; p2 < d.length; p2 += 4){
        if(Math.abs(d[p2] - tc[0]) <= 32 && Math.abs(d[p2+1] - tc[1]) <= 32
           && Math.abs(d[p2+2] - tc[2]) <= 32) continue;
        var k2 = (d[p2] << 16) | (d[p2+1] << 8) | d[p2+2];
        counts.set(k2, (counts.get(k2) || 0) + 1);
        kept++;
      }
      if(!kept){ out.push({why: "every pixel behind this text is the text's own colour"});
                 continue; }
      best = 0; bestN = -1;
      for(var e2 of counts){ if(e2[1] > bestN){ bestN = e2[1]; best = e2[0]; } }
      bg = [(best >> 16) & 255, (best >> 8) & 255, best & 255];
    }
    // OVER THE WHOLE REGION, NOT OVER WHAT SURVIVED ANY EXCLUSION, and getting
    // that wrong exonerated exactly the invisible text this arm exists to catch.
    var frac = bestN / total;
    // `<=`, so an exact two-colour split (a zebra table, a stripe pattern) is
    // refused rather than admitted: half is not "most of the region".
    if(frac <= flatFraction){
      out.push({why: "the backdrop is not one colour (its commonest covers only "
                     + Math.round(frac * 100) + "% of the area behind this text)",
                bg_fraction: Math.round(frac * 1000) / 1000});
      continue;
    }
    // THE WITNESS: the pixel furthest from the backdrop inside the rects of the letters.
    var ink = null, inkD = -1, gl = nd.glyphs || [];
    for(var g = 0; g < gl.length; g++){
      var gx = Math.max(0, Math.round(gl[g][0] * sx)), gy = Math.max(0, Math.round(gl[g][1] * sy));
      var gw = Math.min(Math.round(gl[g][2] * sx), bmp.width - gx);
      var gh = Math.min(Math.round(gl[g][3] * sy), bmp.height - gy);
      if(gw <= 0 || gh <= 0) continue;
      var gd = x.getImageData(gx, gy, gw, gh).data;
      for(var q = 0; q < gd.length; q += 4){
        var dd = Math.max(Math.abs(gd[q] - bg[0]), Math.abs(gd[q+1] - bg[1]),
                          Math.abs(gd[q+2] - bg[2]));
        if(dd > inkD){ inkD = dd; ink = [gd[q], gd[q+1], gd[q+2]]; }
      }
    }
    if(!ink || inkD < inkMin){
      out.push({why: "nothing is painted where this text should be: no pixel in the area of its "
                     + "letters differs from the backdrop " + rgb(bg) + " by more than "
                     + inkMin + " per channel, so the pixels cannot show the colour the page "
                     + "claims (" + rgb(tc) + ")"});
      continue;
    }
    var u = [tc[0] - bg[0], tc[1] - bg[1], tc[2] - bg[2]];
    var v = [ink[0] - bg[0], ink[1] - bg[1], ink[2] - bg[2]];
    var uu = u[0] * u[0] + u[1] * u[1] + u[2] * u[2];
    var alpha = uu > 0 ? (v[0] * u[0] + v[1] * u[1] + v[2] * u[2]) / uu : NaN;
    var a = Math.max(0, Math.min(1, alpha));
    var dev = Math.max(Math.abs(ink[0] - (bg[0] + a * u[0])), Math.abs(ink[1] - (bg[1] + a * u[1])),
                       Math.abs(ink[2] - (bg[2] + a * u[2])));
    if(!(alpha > 0) || dev > tol){
      out.push({why: "the pixels do not show the colour the page claims: the glyph pixel furthest "
                     + "from the backdrop " + rgb(bg) + " is " + rgb(ink) + ", where the page says "
                     + rgb(tc) + ", and iris does not guess which of the two is true",
                bg: bg.join(","), ink: ink.join(","), alpha: Math.round(alpha * 1000) / 1000,
                dev: Math.round(dev * 10) / 10});
      continue;
    }
    // FOUR DECIMALS, NOT TWO, AND ROUNDING MUST NEVER DECIDE A VERDICT. At two
    // places #959595 on white reads 2.995 -> 3.00, and `3.00 < 3.00` is false,
    // so text BELOW the large minimum passed on the rounding alone. Measured on
    // this binary. The reason string still prints two places.
    out.push({ratio: Math.round(ratio(tc, bg) * 10000) / 10000,
              bg: bg.join(","), bg_fraction: Math.round(frac * 1000) / 1000,
              ink: ink.join(","), alpha: Math.round(alpha * 1000) / 1000,
              dev: Math.round(dev * 10) / 10,
              ink_ratio: Math.round(ratio(ink, bg) * 10000) / 10000});
  }
  return JSON.stringify(out);
}
