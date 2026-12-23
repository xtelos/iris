
new Promise(function (resolve) {
  window.__iris.rec.onstop = function () {
    resolve({chunks: window.__iris.meta, drawn: window.__iris.drawn,
             decoded: window.__iris.decoded, stale: window.__iris.stale,
             errors: window.__iris.errors,
             zooms: window.__iris.zooms, cards: window.__iris.cards_shown,
             cursor_positions: window.__iris.seen.size,
             shields: window.__iris.shields_shown,
             captions: window.__iris.captions_shown,
             // THE RECORDER'S OWN LABEL, read back (P7-34): MediaRecorder relabels the level it was
             // asked for (asked avc1.640028, read back avc1.64002a), so the request is not the answer.
             mime: window.__iris.rec.mimeType,
             // THE RECORDER'S REPORTED SETTING (P7-35), not what the encoder achieved.
             vbps: window.__iris.rec.videoBitsPerSecond,
             // A LIVE TAKE'S FILM THAT STOPPED AT A CAP (P6-32 S5 review, F3) froze its end: `wall_end` is film ms at the cap, and
             // the scripted take never sets it, so for a scripted take this is exactly `performance.now() - t0` as before.
             wall_ms: Math.round(window.__iris.wall_end !== undefined ? window.__iris.wall_end : performance.now() - window.__iris.t0)});
  };
  try { window.__iris.rec.stop(); } catch (e) { resolve({error: String(e)}); }
});
