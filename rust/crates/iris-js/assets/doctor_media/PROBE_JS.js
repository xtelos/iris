(async () => {
  const out = {href: String(location.href), secure: !!self.isSecureContext,
               webcodecs: typeof VideoEncoder !== 'undefined',
               recorder: typeof MediaRecorder !== 'undefined',
               agent: String(navigator.userAgent), encoder: {}, types: {}};
  for (const c of %(codecs)s) {
    if (!out.webcodecs) { out.encoder[c] = null; continue; }
    try {
      const r = await VideoEncoder.isConfigSupported({codec: c, width: 640, height: 360});
      out.encoder[c] = r.supported === true;
    } catch (e) { out.encoder[c] = null; }
  }
  for (const t of %(types)s) {
    if (!out.recorder) { out.types[t] = null; continue; }
    try { out.types[t] = MediaRecorder.isTypeSupported(t) === true; } catch (e) { out.types[t] = null; }
  }
  return JSON.stringify(out);
})()