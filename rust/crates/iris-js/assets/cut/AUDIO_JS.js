(function () {
  const S = window.__iris_adec = {state: 'running'};
  (async function () {
    const blob = new Blob(window.__iris_aparts || [], {type: 'application/octet-stream'});
    window.__iris_aparts = null;
    const ctx = new AudioContext({sampleRate: 48000});
    if (ctx.state !== 'running') { await ctx.resume(); }
    const ab = await ctx.decodeAudioData(await blob.arrayBuffer());
    window.__iris_actx = ctx; window.__iris_abuf = ab; window.__iris_adest = ctx.createMediaStreamDestination();
    S.duration = ab.duration; S.sampleRate = ab.sampleRate; S.channels = ab.numberOfChannels;
    S.length = ab.length; S.stateOfContext = ctx.state; S.bytes = blob.size;
    S.baseLatency = ctx.baseLatency; S.outputLatency = ctx.outputLatency;
    S.state = 'done';
  })().catch(function (e) {
    S.state = 'failed'; S.name = String(e && e.name ? e.name : 'Error');
    S.error = String(e && e.message ? e.message : e);
  });
  return 'started';
})()