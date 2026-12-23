
    if (__WANT_NAME__ === _id.name && __WANT_TEXT__ === _id.text){
      hits.push(el);
      if (found.length < %d){
        found.push({nth: hits.length - 1, w: Math.round(r.width),
                    h: Math.round(r.height), x: Math.round(r.left),
                    y: Math.round(r.top)});
      }
    }