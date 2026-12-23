
  /*@iris:own*/
  function irisFrameScope(e){
    var tag = (irisDom.tag(e) || "").toLowerCase();
    if (tag === "iframe" || tag === "frame") return "frame";
    if ((tag === "object" || tag === "embed") && irisDom.attr(e, "data")
        || tag === "embed" && irisDom.attr(e, "src")) return "embed";
    return null;
  }
