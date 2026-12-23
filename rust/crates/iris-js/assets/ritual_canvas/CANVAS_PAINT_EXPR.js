
(function(){
  var out = [];
  var list = document.querySelectorAll("canvas");
  for (var i = 0; i < list.length && i < __CAP__; i++) {
    var c = list[i], r = {w: c.width, h: c.height, read_ok: false, painted: 0};
    if (!c.width || !c.height) { out.push(r); continue; }
    try {
      var off = document.createElement("canvas");
      off.width = Math.min(c.width, 128);
      off.height = Math.min(c.height, 128);
      var g = off.getContext("2d");
      g.clearRect(0, 0, off.width, off.height);
      g.drawImage(c, 0, 0, off.width, off.height);
      var d = g.getImageData(0, 0, off.width, off.height).data;
      var opaque = 0;
      for (var j = 3; j < d.length; j += 4) if (d[j] !== 0) opaque++;
      r.read_ok = true;
      r.painted = opaque;
      r.total = d.length / 4;
    } catch (e) {
      // A tainted canvas (a cross-origin texture) throws outright. read_ok
      // stays false, which is a THIRD state: iris did not even get a number.
      r.error = String(e).slice(0, 80);
    }
    out.push(r);
  }
  return JSON.stringify(out);
})()
