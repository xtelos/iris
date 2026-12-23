
  function irisCandidates(left, right, top_, bottom){
    var cands = [];
    [0.5, 0.75, 0.25, 0.97, 0.03].forEach(function(fy){
      [0.5, 0.25, 0.75].forEach(function(fx){
        cands.push([left + (right - left) * fx, top_ + (bottom - top_) * fy]);
      });
    });
    return cands;
  }
