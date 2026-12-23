
new Promise(function (resolve) {
  var img = new Image();
  img.onerror = function () { resolve(null); };
  img.onload = function () {
    var c = document.createElement('canvas');
    c.width = img.naturalWidth; c.height = img.naturalHeight;
    var g = c.getContext('2d');
    g.drawImage(img, 0, 0);
    var boxes = %(boxes)s, step = %(step)d, scale = %(scale)f;
    // THE GRID FIRST, so a box is never hidden under a rule.
    g.save();
    g.strokeStyle = 'rgba(255,0,128,0.28)';
    g.fillStyle = 'rgba(255,0,128,0.85)';
    g.lineWidth = 1;
    g.font = '11px monospace';
    g.textBaseline = 'top';
    for (var x = step; x * scale < c.width; x += step) {
      g.beginPath();
      g.moveTo(Math.round(x * scale) + 0.5, 0);
      g.lineTo(Math.round(x * scale) + 0.5, c.height);
      g.stroke();
      g.fillText(String(x), Math.round(x * scale) + 2, 2);
    }
    for (var y = step; y * scale < c.height; y += step) {
      g.beginPath();
      g.moveTo(0, Math.round(y * scale) + 0.5);
      g.lineTo(c.width, Math.round(y * scale) + 0.5);
      g.stroke();
      g.fillText(String(y), 2, Math.round(y * scale) + 2);
    }
    g.restore();
    for (var i = 0; i < boxes.length; i++) {
      var b = boxes[i];
      var x0 = b.x * scale, y0 = b.y * scale;
      var w = b.w * scale, h = b.h * scale;
      g.save();
      g.strokeStyle = 'rgba(0,180,255,0.95)';
      g.lineWidth = 2;
      g.strokeRect(Math.round(x0) + 0.5, Math.round(y0) + 0.5,
                   Math.round(w), Math.round(h));
      // THE LABEL SITS INSIDE THE BOX WHEN IT WOULD OTHERWISE FALL OFF THE TOP
      // OF THE PICTURE. A ref nobody can read is a ref nobody can use.
      var lh = 15;
      var ly = y0 - lh < 0 ? y0 + 1 : y0 - lh;
      var text = b.label;
      g.font = 'bold 12px monospace';
      var tw = g.measureText(text).width + 8;
      g.fillStyle = 'rgba(0,180,255,0.95)';
      g.fillRect(Math.round(x0), Math.round(ly), Math.round(tw), lh);
      g.fillStyle = '#00232e';
      g.textBaseline = 'top';
      g.fillText(text, Math.round(x0) + 4, Math.round(ly) + 2);
      g.restore();
    }
    resolve(c.toDataURL('image/png').split(',')[1]);
  };
  img.src = %(png)s;
});
