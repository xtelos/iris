(async function () {
  const blob = new Blob(window.__iris_parts || [], {type: 'video/mp4'});
  window.__iris_parts = null;
  const v = document.createElement('video');
  v.muted = true; v.playsInline = true; v.preload = 'auto';
  v.src = URL.createObjectURL(blob);
  await new Promise(function (res, rej) {
    v.onloadeddata = res;
    v.onerror = function () { rej(new Error('the take did not decode (video error ' + (v.error ? v.error.code : '?') + ')')); };
  });
  window.__iris_v = v;
  return JSON.stringify({width: v.videoWidth, height: v.videoHeight, duration: v.duration, bytes: blob.size,
                         href: String(location.href)});
})()