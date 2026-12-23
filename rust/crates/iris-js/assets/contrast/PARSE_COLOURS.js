
function(list){
  var out = [];
  var x = new OffscreenCanvas(1, 1).getContext('2d', {willReadFrequently: true});
  function fill(css, start){
    x.clearRect(0, 0, 1, 1);
    x.fillStyle = start;
    x.fillStyle = css;
    x.fillRect(0, 0, 1, 1);
    var d = x.getImageData(0, 0, 1, 1).data;
    return [d[0], d[1], d[2], d[3]];
  }
  for(var i = 0; i < list.length; i++){
    var css = list[i];
    if(/currentcolor/i.test(css)){ out.push({why: "unparseable"}); continue; }
    var a = fill(css, '#000000'), b = fill(css, '#ffffff');
    if(a[0] !== b[0] || a[1] !== b[1] || a[2] !== b[2] || a[3] !== b[3]){
      out.push({why: "unparseable"}); continue;
    }
    if(a[3] < 255){ out.push({why: "translucent"}); continue; }
    out.push({rgb: [a[0], a[1], a[2]]});
  }
  return JSON.stringify(out);
}
