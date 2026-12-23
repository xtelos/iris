
function(){
  var f = this.files || [];
  var out = [];
  for (var i = 0; i < f.length && i < 64; i++) out.push([f[i].name, f[i].size]);
  return JSON.stringify({n: f.length, files: out, connected: !!this.isConnected});
}
