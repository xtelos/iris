
function () {
  var r = this.getBoundingClientRect();
  if (!(innerWidth > 0 && innerHeight > 0)) return JSON.stringify(null);
  return JSON.stringify([r.x / innerWidth, r.y / innerHeight,
                         r.width / innerWidth, r.height / innerHeight]);
}
