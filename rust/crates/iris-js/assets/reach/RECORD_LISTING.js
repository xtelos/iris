
    var _id = {name: irisDescribe(el),
               text: (irisDom.text(el) || '').trim().slice(0, %d)};
    if (out.clickable.length < %d){
      out.clickable.push({name: _id.name, text: _id.text,
                          how: handler ? 'handler' : 'cursor',
                          w: Math.round(r.width), h: Math.round(r.height)});
    }