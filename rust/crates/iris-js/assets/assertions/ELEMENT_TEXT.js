
function(){
  /*@iris:renderedText*/
  /*@iris:secretField*/
  var sink = {secret: false};
  var text = irisRenderedText(this, true, sink).join("").trim();
  return JSON.stringify({text: text, credential_field: sink.secret || irisSecretField(this)});
}
