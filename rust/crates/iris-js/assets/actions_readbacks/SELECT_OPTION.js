
function(want){
  var tag = (this.tagName || "").toLowerCase();
  if(tag !== "select"){
    return JSON.stringify({tag: tag, took: false, options: []});
  }
  var labels = [];
  var hit = -1;
  for(var i = 0; i < this.options.length; i++){
    var o = this.options[i];
    labels.push(o.text);
    if(hit < 0 && (o.value === want || o.text === want
                   || o.text.trim() === String(want).trim())) hit = i;
  }
  if(hit < 0) return JSON.stringify({tag: tag, took: false, options: labels});
  this.selectedIndex = hit;
  this.dispatchEvent(new Event("input", {bubbles: true}));
  this.dispatchEvent(new Event("change", {bubbles: true}));
  return JSON.stringify({tag: tag, took: this.selectedIndex === hit,
                         selected: this.value, label: this.options[hit].text,
                         index: hit, options: labels});
}
