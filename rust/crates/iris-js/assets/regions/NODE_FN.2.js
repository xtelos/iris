
  var m = irisMeasure(this, [this.getBoundingClientRect()], true);
  return JSON.stringify({m: [m], vw: innerWidth, vh: innerHeight,
                         sx: scrollX, sy: scrollY, dpr: devicePixelRatio});
}
