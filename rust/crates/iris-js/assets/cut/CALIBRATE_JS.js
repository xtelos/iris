(async function (cfg) {
  const v = window.__iris_v, W = cfg.w, H = cfg.h, EV = [0.15, 0.40, 0.66], SR = 48000;
  const ctx = new AudioContext({sampleRate: SR});
  if (ctx.state !== 'running') { await ctx.resume(); }
  const buf = ctx.createBuffer(1, SR, SR), d = buf.getChannelData(0);
  EV.forEach(function (e) {
    const s = Math.round(e * SR);
    for (let i = 0; i < 0.02 * SR; i++) { d[s + i] = 0.8 * Math.sin(2 * Math.PI * 2000 * i / SR); }
  });
  const dest = ctx.createMediaStreamDestination();
  const c = document.createElement('canvas'); c.width = W; c.height = H; document.body.appendChild(c);
  const g = c.getContext('2d', {alpha: false});
  let n = 0;
  function paint() {
    n += 1;
    g.fillStyle = '#202020'; g.fillRect(0, 0, W, H);
    g.fillStyle = (n & 1) ? '#707070' : '#303030'; g.fillRect(0, 0, 8, 8);
  }
  v.pause(); v.currentTime = 0;
  await new Promise(function (r) { v.onseeked = r; });
  paint();
  const stream = c.captureStream(cfg.fps);
  dest.stream.getAudioTracks().forEach(function (tr) { stream.addTrack(tr); });
  const rec = new MediaRecorder(stream, {mimeType: cfg.mime});
  const chunks = [];
  rec.ondataavailable = function (e) { if (e.data && e.data.size) { chunks.push(e.data); } };
  const stopped = new Promise(function (r) { rec.onstop = r; });
  let live = true;
  function draw() { if (!live) { return; } paint(); v.requestVideoFrameCallback(draw); }
  v.requestVideoFrameCallback(draw);
  rec.start();
  const src = ctx.createBufferSource(); src.buffer = buf; src.connect(dest); src.start(ctx.currentTime);
  await v.play();
  await new Promise(function (r) { setTimeout(r, 1000); });
  live = false; v.pause(); try { src.stop(); } catch (e) {}
  rec.stop(); await stopped;
  const blob = new Blob(chunks, {type: rec.mimeType});
  const ab = await ctx.decodeAudioData(await blob.arrayBuffer());
  const ch = ab.getChannelData(0), rate = ab.sampleRate, on = [];
  let last = -1e9;
  for (let i = 0; i < ch.length; i++) {
    if (Math.abs(ch[i]) > 0.1) { if (i - last > 0.1 * rate) { on.push(i / rate); } last = i; }
  }
  // the take's video goes back to its first frame, paused: the pass starts from the state PREPARE left
  v.currentTime = 0;
  await new Promise(function (r) { v.onseeked = r; });
  return JSON.stringify({audio_onsets: on, events: EV, decoded: ab.duration, blob_bytes: blob.size,
                         mime: rec.mimeType});
})(%s)