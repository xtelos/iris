
function () {
  var r = this.getBoundingClientRect();
  return JSON.stringify(
      [r.x, r.y, r.width, r.height,
       document.documentElement.clientWidth,
       document.documentElement.clientHeight]);
}
