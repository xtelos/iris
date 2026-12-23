(function (cfg) {
  const S = window.__iris_cut = {state: 'warming', mediaTime: 0, presented: 0, drawn: 0, error: null,
                                 size: 0, mime: null, skipped: 0, seeks: 0, marks: [], audio_starts: []};
  (async function () {
    try {
      const v = window.__iris_v, W = cfg.w, H = cfg.h, T = cfg.t, XS = cfg.x, YS = cfg.y;
      const FIT = cfg.fit || [], R = cfg.fit_rect, SW = cfg.sw, SH = cfg.sh;
      const c = document.createElement('canvas'); c.width = W; c.height = H; document.body.appendChild(c);
      const g = c.getContext('2d', {alpha: false});
      function at(t) {
        const hi = T.length - 1;
        if (t <= T[0]) { return [XS[0], YS[0]]; }
        if (t >= T[hi]) { return [XS[hi], YS[hi]]; }
        let a = 0, b = hi;
        while (b - a > 1) { const m = (a + b) >> 1; if (T[m] <= t) { a = m; } else { b = m; } }
        const f = (t - T[a]) / (T[b] - T[a]);
        return [Math.floor(XS[a] + (XS[b] - XS[a]) * f + 0.5), Math.floor(YS[a] + (YS[b] - YS[a]) * f + 0.5)];
      }
      function fitted(t) {
        for (let i = 0; i < FIT.length; i++) { if (t >= FIT[i][0] && t < FIT[i][1]) { return true; } }
        return false;
      }
      // A title or end card and the sign-in shield are drawn at the centre of the WHOLE frame: the whole
      // frame is shown, scaled down inside the output with black bars (the only scaled draw in the cut).
      // P7-42b: what iris DRAWS on top of the crop, every number of it from the plan (the timeline's
      // captions, target rects, cursor samples and clicks). Nothing here reads a pixel back.
      const CAPS = cfg.caps || [], CUR = cfg.cur || null, RIP = cfg.rip || null, HIDE = cfg.hide || [],
            CS = cfg.caps_style || {};
      function hidden(t) {
        for (let i = 0; i < HIDE.length; i++) { if (t >= HIDE[i][0] && t < HIDE[i][1]) { return true; } }
        return false;
      }
      // THE LIVE COMPOSITOR'S VIEW, followed (review round): the cursor and the ripples are positions of
      // the unzoomed frame and are mapped through the zoom in effect AT THE FRAME BEING DRAWN, the way
      // the live ones are, never once at the time a sample was banked (a cursor at rest during a zoom
      // would stay where it was before it).
      const ZM = cfg.zm || [];
      function ease(k) { return k < 0.5 ? 4 * k * k * k : 1 - Math.pow(-2 * k + 2, 3) / 2; }
      function viewAt(t) {
        let lo = -1;
        for (let a = 0, b = ZM.length - 1; a <= b;) {
          const m = (a + b) >> 1;
          if (ZM[m][0] <= t) { lo = m; a = m + 1; } else { b = m - 1; }
        }
        if (lo < 0) { return [0, 0, 1, 1]; }
        const z = ZM[lo], k = z[1] <= 0 ? 1 : Math.min(1, Math.max(0, (t - z[0]) / z[1]));
        if (k >= 1) { return [z[6], z[7], z[8], z[9]]; }
        const e = ease(k);
        return [z[2] + (z[6] - z[2]) * e, z[3] + (z[7] - z[3]) * e, z[4] + (z[8] - z[4]) * e,
                z[5] + (z[9] - z[5]) * e];
      }
      function zmap(t, x, y) {
        if (!ZM.length) { return [x, y]; }
        const v = viewAt(t);
        return [((x / SW) - v[0]) / v[2] * SW, ((y / SH) - v[1]) / v[3] * SH];
      }
      // P7-43: A FIT AND A MAGNIFIER INSET, from the plan's own numbers. A fit is `[t0, ease in, t2, ease
      // out, x, y, w, h]` (a box of the TAKE frame in source pixels): while one is in effect the output
      // shows a region that eases from the crop window to that box, drawn scaled to fill the output (the
      // one scaled draw besides a card). An inset is the same envelope plus a source rect and a box in
      // OUTPUT pixels. Neither is drawn over a card or the shield (`hidden`) or a removed span.
      const FZ = cfg.fz || [], INS = cfg.ins || [], IS = cfg.ins_style || {};
      function envelope(a, t) {
        if (t <= a[0]) { return 0; }
        if (a[1] > 0 && t < a[0] + a[1]) { return ease((t - a[0]) / a[1]); }
        if (t <= a[2]) { return 1; }
        if (a[3] > 0 && t < a[2] + a[3]) { return 1 - ease((t - a[2]) / a[3]); }
        return 0;
      }
      let FR = null;     // the fit's region in source pixels at the frame being drawn, or null
      function fitRegion(t, p) {
        for (let i = 0; i < FZ.length; i++) {
          const e = envelope(FZ[i], t);
          if (e > 0) {
            const f = FZ[i];
            return [p[0] + (f[4] - p[0]) * e, p[1] + (f[5] - p[1]) * e, W + (f[6] - W) * e, H + (f[7] - H) * e];
          }
        }
        return null;
      }
      function insets(t, p) {
        if (hidden(t)) { return; }
        for (let i = 0; i < INS.length; i++) {
          const a = INS[i], e = envelope(a, t);
          if (e <= 0) { continue; }
          const sx = a[4], sy = a[5], sw = a[6], sh = a[7], bx = a[8], by = a[9], bw = a[10], bh = a[11];
          const cx = bx + bw / 2, cy = by + bh / 2, dw = bw * e, dh = bh * e, k = IS.k || 1;
          g.save();
          g.globalAlpha = e;
          // the leader and the source's outline: where the magnified part is
          g.strokeStyle = IS.edge; g.lineWidth = 3 * k; g.strokeRect(sx - p[0], sy - p[1], sw, sh);
          g.strokeStyle = IS.border; g.lineWidth = 1.5 * k; g.strokeRect(sx - p[0], sy - p[1], sw, sh);
          // from the source's corner nearest the box to the box's nearest corner, so the line does not
          // run across the magnified part or the copy
          const right = cx > sx - p[0] + sw / 2, below = cy > sy - p[1] + sh / 2;
          g.beginPath();
          g.moveTo(sx - p[0] + (right ? sw : 0), sy - p[1] + (below ? sh : 0));
          g.lineTo(cx + (right ? -dw / 2 : dw / 2), cy + (below ? -dh / 2 : dh / 2));
          g.strokeStyle = IS.edge; g.lineWidth = 3 * k; g.stroke();
          g.strokeStyle = IS.border; g.lineWidth = 1.5 * k; g.stroke();
          g.drawImage(v, sx, sy, sw, sh, cx - dw / 2, cy - dh / 2, dw, dh);
          g.strokeStyle = IS.edge; g.lineWidth = 4 * k; g.strokeRect(cx - dw / 2, cy - dh / 2, dw, dh);
          g.strokeStyle = IS.border; g.lineWidth = 2 * k; g.strokeRect(cx - dw / 2, cy - dh / 2, dw, dh);
          g.restore();
        }
      }
      function curAt(t) {
        const T = CUR.t, n = T.length;
        if (t < T[0]) { return null; }
        // a track the compositor capped ends at its last sample: it is not held across the rest of the film
        if (CUR.end !== null && t > CUR.end) { return null; }
        if (t >= T[n - 1]) { return zmap(t, CUR.x[n - 1], CUR.y[n - 1]); }
        let a = 0, b = n - 1;
        while (b - a > 1) { const m = (a + b) >> 1; if (T[m] <= t) { a = m; } else { b = m; } }
        // the live cursor HOLDS between glides: samples further apart than the gap are two movements
        if (T[b] - T[a] > CUR.gap) { return zmap(t, CUR.x[a], CUR.y[a]); }
        const f = T[b] > T[a] ? (t - T[a]) / (T[b] - T[a]) : 0;
        return zmap(t, CUR.x[a] + (CUR.x[b] - CUR.x[a]) * f, CUR.y[a] + (CUR.y[b] - CUR.y[a]) * f);
      }
      function drawCaption(c) {
        g.save();
        g.fillStyle = CS.fill; g.fillRect(c.r[0], c.r[1], c.r[2], c.r[3]);
        g.fillStyle = CS.ink; g.font = c.fs + 'px sans-serif';
        g.textBaseline = 'middle'; g.textAlign = 'left';
        const top = c.r[1] + (c.r[3] - c.lh * c.lines.length) / 2;
        for (let k = 0; k < c.lines.length; k++) {
          g.fillText(c.lines[k], c.r[0] + c.mx, top + c.lh * (k + 0.5), c.r[2] - 2 * c.mx);
        }
        g.restore();
      }
      function drawCursor(x, y) {
        const k = CUR.k;
        g.save();
        g.translate(x, y);
        g.strokeStyle = CUR.edge; g.fillStyle = CUR.colour;
        if (CUR.style === 'ring') {
          g.lineWidth = 4.5 * k; g.beginPath(); g.arc(0, 0, 14 * k, 0, 6.284); g.stroke();
          g.strokeStyle = CUR.colour; g.lineWidth = 3 * k; g.beginPath(); g.arc(0, 0, 14 * k, 0, 6.284); g.stroke();
        } else if (CUR.style === 'dot') {
          g.lineWidth = 1.5 * k; g.beginPath(); g.arc(0, 0, 8 * k, 0, 6.284); g.fill(); g.stroke();
        } else {
          g.scale(1.4 * k, 1.4 * k); g.lineWidth = 1.2 / 1.4;
          g.beginPath(); g.moveTo(0, 0); g.lineTo(0, 18); g.lineTo(5, 13.5); g.lineTo(8.5, 20.5);
          g.lineTo(11, 19.3); g.lineTo(7.6, 12.4); g.lineTo(13, 12.2); g.closePath(); g.fill(); g.stroke();
        }
        g.restore();
      }
      function overlay(t, p) {
        for (let i = 0; i < CAPS.length; i++) {
          const c = CAPS[i];
          for (let j = 0; j < c.a.length; j++) {
            if (t >= c.a[j][0] && t < c.a[j][1]) { drawCaption(c); break; }
          }
        }
        if (hidden(t)) { return; }
        if (RIP) {
          for (let i = 0; i < RIP.t.length; i++) {
            const age = (t - RIP.t[i]) / RIP.dur;
            if (age < 0 || age >= 1) { continue; }
            // THE PLANNER'S END (P7-40 review): a ripple that a removed span cut ends where the span began
            // and is NOT resumed after it (`RIP.e[i]`, only present in a cut that removes something).
            if (RIP.e && t >= RIP.e[i]) { continue; }
            g.save();
            g.strokeStyle = RIP.colour; g.globalAlpha = 0.9 * (1 - age); g.lineWidth = 3 * RIP.k;
            const z = zmap(t, RIP.x[i], RIP.y[i]);
            const rx = FR ? (z[0] - FR[0]) / FR[2] * W : z[0] - p[0];
            const ry = FR ? (z[1] - FR[1]) / FR[3] * H : z[1] - p[1];
            g.beginPath(); g.arc(rx, ry, (12 + age * 34) * RIP.k, 0, 6.284);
            g.stroke(); g.restore();
          }
        }
        if (CUR) {
          const q = curAt(t);
          if (q) {
            if (FR) { drawCursor((q[0] - FR[0]) / FR[2] * W, (q[1] - FR[1]) / FR[3] * H); }
            else { drawCursor(q[0] - p[0], q[1] - p[1]); }
          }
        }
      }
      function paint(t) {
        if (R && fitted(t)) {
          g.fillStyle = '#000'; g.fillRect(0, 0, W, H);
          g.drawImage(v, 0, 0, SW, SH, R[0], R[1], R[2], R[3]);
          return;
        }
        const p = at(t);
        FR = (FZ.length && !hidden(t)) ? fitRegion(t, p) : null;
        if (FR) { g.drawImage(v, FR[0], FR[1], FR[2], FR[3], 0, 0, W, H); }
        else { g.drawImage(v, p[0], p[1], W, H, 0, 0, W, H); }
        if (INS.length) { insets(t, p); }
        if (CAPS.length || CUR || RIP) { overlay(t, p); }
        if (RS.length) { badge(t); }
      }
      // P7-40: THE REMOVED SPANS (take clock, sorted, disjoint). A frame whose media time is inside one is
      // NEVER drawn (so no pixel of it can reach the recorder), the recorder is paused across it (so the
      // output's clock does not run while nothing is drawn: no frozen frame, no gap) and a span of at least
      // `seek_min` seconds is seeked over (so the pass does not wait the span out). A cut with no removed
      // span takes none of these branches and is the P7-42 pass.
      const RM = cfg.rm || [], TRIM = RM.length > 0, KE = (cfg.ke === undefined) ? null : cfg.ke,
            SEEKMIN = cfg.seek_min || 0.3, K0 = cfg.k0 || 0;
      function removedSpan(t) {
        for (let i = 0; i < RM.length; i++) { if (t >= RM[i][0] && t < RM[i][1]) { return i; } }
        return -1;
      }
      // P7-46: THE RAMPS, from the plan's schedule (take clock, sorted, disjoint, never inside a removed span, a
      // card, the sign-in shield or a step that did not succeed). `RS[j]` is `{t: [t0, t1], s: speed, b: badge}`.
      // The rate of the <video> is set when the first frame at or after an edge is presented (so it changes on a
      // frame boundary, at most one source frame late: the output clock is MEASURED at that frame and reported),
      // and the frame loop reads the take's own media time, so every overlay, the crop and the badge follow the
      // take's clock through a ramp. A cut with no ramp takes none of these branches.
      const RS = cfg.rs || [], RBS = cfg.rbs || {};
      if (RS.length) { S.ramp_presented = RS.map(function () { return 0; }); S.rate_changes = 0; }
      function rampAt(t) {
        for (let i = 0; i < RS.length; i++) { if (t >= RS[i].t[0] && t < RS[i].t[1]) { return i; } }
        return -1;
      }
      let curRamp = -1, firstMarked = false;
      function badge(t) {
        const j = rampAt(t);
        if (j < 0 || !RS[j].b) { return; }
        const b = RS[j].b, r = b.r;
        g.save();
        g.fillStyle = RBS.fill; g.strokeStyle = RBS.edge; g.lineWidth = Math.max(1, b.fs / 12);
        const rad = Math.round(b.fs * 0.35);
        g.beginPath();
        g.moveTo(r[0] + rad, r[1]); g.lineTo(r[0] + r[2] - rad, r[1]); g.quadraticCurveTo(r[0] + r[2], r[1], r[0] + r[2], r[1] + rad);
        g.lineTo(r[0] + r[2], r[1] + r[3] - rad); g.quadraticCurveTo(r[0] + r[2], r[1] + r[3], r[0] + r[2] - rad, r[1] + r[3]);
        g.lineTo(r[0] + rad, r[1] + r[3]); g.quadraticCurveTo(r[0], r[1] + r[3], r[0], r[1] + r[3] - rad);
        g.lineTo(r[0], r[1] + rad); g.quadraticCurveTo(r[0], r[1], r[0] + rad, r[1]); g.closePath();
        g.fill(); g.stroke();
        g.fillStyle = RBS.ink; g.font = 'bold ' + b.fs + 'px sans-serif';
        g.textBaseline = 'middle'; g.textAlign = 'center';
        g.fillText(b.text, r[0] + r[2] / 2, r[1] + r[3] / 2 + 1);
        g.restore();
      }
      // A paused, never-played <video> draws BLANK in headless (P7-06): play once, pause, seek to 0 and
      // draw the real first frame BEFORE the recorder starts. With a removed span at the start the first
      // frame is not drawn at all: the pass seeks to the first kept time and the recorder starts at the
      // first kept frame.
      await v.play(); v.pause();
      v.currentTime = TRIM ? K0 : 0;
      await new Promise(function (r) { v.onseeked = r; });
      if (!TRIM) { paint(0); }
      const stream = c.captureStream(cfg.fps);
      // P7-44: THE SUPPLIED AUDIO, a track of the same stream the recorder muxes (Chrome's muxer, never
      // iris's). It is played from the take's own clock, so audio second T is take second T; it is started
      // `AU.delay` seconds late (P7-06: Chrome's mux leads the video by a constant, so the compensation
      // is a delay), stopped across a removed span and restarted at the first kept frame after it. A cut
      // with no audio takes none of these branches.
      const AU = cfg.audio || null;
      let asrc = null, again = null, sched = null;
      if (AU) {
        window.__iris_adest.stream.getAudioTracks().forEach(function (tr) { stream.addTrack(tr); });
        // P7-46: THE STREAM MUST KEEP RUNNING ACROSS A RAMP. The supplied audio is stopped over a ramp (never
        // sped up) while the recorder keeps recording, and a MediaStreamAudioDestinationNode with nothing
        // connected stops delivering frames, so the recorder's audio timeline collapses: measured, a 3 s ramp
        // left the muxed audio 3 s short and every later tone 3 s early. A constant source at zero keeps one
        // input connected for the whole pass, so the stream delivers digital silence while the source is
        // stopped. A cut with no ramp does not add it (that cut is the P7-44 pass).
        if (RS.length) {
          const keep = window.__iris_actx.createConstantSource();
          keep.offset.value = 0; keep.connect(window.__iris_adest); keep.start();
          window.__iris_keep = keep;
        }
      }
      function audioStop(why) {
        rzClose(why || 'the audio was stopped or restarted first');
        if (asrc) { try { asrc.stop(); } catch (e) {} try { asrc.disconnect(); } catch (e) {} asrc = null; }
        if (again) { try { again.disconnect(); } catch (e) {} again = null; }
      }
      function audioFrom(t) {
        if (!AU) { return; }
        audioStop();
        const ab = window.__iris_abuf;
        if (t >= ab.duration) { S.audio_starts.push([t, null]); return; }
        asrc = window.__iris_actx.createBufferSource();
        asrc.buffer = ab;
        // a cut with a ramp routes the source through a gain so the one re-alignment after a ramp can cross-fade
        if (RS.length) { again = window.__iris_actx.createGain(); asrc.connect(again); again.connect(window.__iris_adest); }
        else { asrc.connect(window.__iris_adest); }
        const when = window.__iris_actx.currentTime + AU.delay;
        asrc.start(when, t);
        sched = {c: when, m: t};
        S.audio_starts.push([t, performance.now()]);
      }
      // P7-46 review (MED-2): THE AUDIO IS RE-ALIGNED AFTER A RAMP. The audio restarts at the first frame
      // presented after a ramp, but that frame is not a fair reference: setting `playbackRate` there re-bases the
      // <video>'s clock and the frames that follow are presented 0 to 2 display frames (0 to 33 ms) later against
      // their media time than the first one was, settling within 0.5 s (once in 13 measured runs only after
      // 1 s). Measured, the audio otherwise sounded 17 to 48 ms (mean 32) early against the picture for the rest
      // of the cut. So the frames 0.6 to 1.4 s after the restart are read (`performance.now()` less the media
      // time: where media 0 would be painted, and the audio clock against the wall clock), their MEANS taken, and
      // the audio is moved to the place against the picture it had BEFORE the ramp (the mean over that stretch's
      // own frames, `lagPre`; the calibrated delay where it had too few): a new source is started at a future
      // instant at the media time that puts it there and the old one fades out over the same few ms (a splice
      // would click). The next second's frames are then read against the line it was moved to; a mean further
      // than RZ_REDO_MS from it (the display's pacing stepped again) moves it once more, at most RZ_PASSES in all.
      // What was done and what remained is measured and reported (`ramp_resync`), not assumed.
      const RZ_SKIP = 0.60, RZ_END = 1.40, RZ_HOLD = 1.0, RZ_MIN = 4, RZ_FADE = 0.008, RZ_PRE = 0.30,
            RZ_PASSES = 2, RZ_REDO_MS = 8;
      if (AU && RS.length) { S.resync = []; }
      let rz = null, win = [], lagPre = null;
      function mean(xs) { let a = 0; for (let i = 0; i < xs.length; i++) { a += xs[i]; } return a / xs.length; }
      function r4(x) { return Math.round(x * 10000) / 10000; }
      // ms the audio sounds after the picture over the frames painted since the source began (at least RZ_PRE s
      // in), from the source's own schedule; null where there were too few
      function lagFromWindow() {
        // D-12 (Rust only): the SPREAD of the window the target is the mean of (the largest distance of one frame's
        // lag from the mean, ms), left on the function for `rzOpen`; null where there is no window to read
        lagFromWindow.spread = null;
        if (!sched) { return null; }
        const fr = win.filter(function (f) { return f[0] >= sched.m + RZ_PRE; });
        if (fr.length < RZ_MIN) { return null; }
        const a = mean(fr.map(function (f) { return f[2] - f[1] / 1000; }));
        const m = mean(fr.map(function (f) { return (sched.c + (f[0] - sched.m) - a) * 1000 - f[1]; }));
        // each frame read against its OWN audio-clock offset (the mean of these is `m`): a frame that was presented late, and an audio clock that
        // moved against the wall between two frames, both show as spread
        let sp = 0;
        for (let i = 0; i < fr.length; i++) {
          sp = Math.max(sp, Math.abs((sched.c + (fr[i][0] - sched.m) - (fr[i][2] - fr[i][1] / 1000)) * 1000 - fr[i][1] - m));
        }
        lagFromWindow.spread = sp;
        return m;
      }
      function rzOpen(t) {
        const spread = (lagPre !== null && typeof lagFromWindow.spread === 'number') ? lagFromWindow.spread : null;
        const row = {t: t, applied: false, passes: 0, frames: 0, target: lagPre === null ? 'delay' : 'pre-ramp',
                     target_lag_s: null, target_spread_s: spread === null ? null : Math.ceil(spread * 10) / 10000,
                     correction_s: null, window_jitter_s: null, held_error_s: null,
                     held_frames: 0, why: null,
                     // D-12 (Rust only): what `ramp_resync_error_s` is the sum of beside the figures above, read by the host
                     // and NEVER written to the sidecar (the host keeps the keys it knows): the spread of the audio clock
                     // against the wall in the window the move was read from, its largest distance from the line the audio
                     // was moved to over the second held after the last move, the WORST single frame of that second's distance from
                     // the same line (`held_error_s` is its mean, and a mean is not a bound on it), and the two spreads a second
                     // move was gated on (written wherever that gate was judged, the move made or declined). Each is rounded UP to
                     // 0.1 ms, so no term of the host's sum is below what was read
                     audio_spread_s: null, audio_slip_s: null, held_worst_s: null, gate_frames_spread_s: null, gate_audio_spread_s: null};
        S.resync.push(row);
        rz = {row: row, t: t, d: [], a: [], origin: null, at: null, hold: [], holdA: [],
              lag: lagPre === null ? AU.delay * 1000 : lagPre, spread: spread, aref: null, unstable: null};
        lagPre = null;
      }
      function rzClose(why) {
        if (!rz) { return; }
        const r = rz.row;
        if (rz.hold.length) { r.held_frames = rz.hold.length; r.held_error_s = r4(mean(rz.hold) / 1000); }
        // D-12 (Rust only): how far the audio clock, read against the wall at each held frame, sat from the reading the audio was moved by
        if (rz.aref !== null && rz.holdA.length) {
          let slip = 0;
          for (let i = 0; i < rz.holdA.length; i++) { slip = Math.max(slip, Math.abs(rz.holdA[i] - rz.aref)); }
          r.audio_slip_s = Math.ceil(slip * 10000) / 10000;
        }
        // D-12 (Rust only): the largest distance of one held frame from the line the audio was moved to (ms in `rz.hold`, seconds on the row)
        if (rz.hold.length) {
          let worst = 0;
          for (let i = 0; i < rz.hold.length; i++) { worst = Math.max(worst, Math.abs(rz.hold[i])); }
          r.held_worst_s = Math.ceil(worst * 10) / 10000;
        }
        if (!r.applied && r.why === null) { r.why = why; }
        rz = null;
      }
      // move the audio so the media time `origin` puts under the wall clock sounds `rz.lag` after the picture
      function rzMove(t, origin, a) {
        const r = rz.row, ctx = window.__iris_actx, ab = window.__iris_abuf;
        let when = ctx.currentTime + 0.012, off = when - a - rz.lag / 1000 - origin / 1000;
        if (off < 0) { when -= off; off = 0; }
        if (off >= ab.duration) { rzClose('the aligned place is past the end of the audio'); return false; }
        const old = asrc, oldGain = again;
        const ng = ctx.createGain(), ns = ctx.createBufferSource();
        ns.buffer = ab; ns.connect(ng); ng.connect(window.__iris_adest);
        ng.gain.setValueAtTime(0, when); ng.gain.linearRampToValueAtTime(1, when + RZ_FADE);
        ns.start(when, off);
        if (oldGain) { oldGain.gain.setValueAtTime(1, when); oldGain.gain.linearRampToValueAtTime(0, when + RZ_FADE); }
        try { old.stop(when + RZ_FADE + 0.005); } catch (e) {}
        setTimeout(function () {
          try { old.disconnect(); } catch (e) {} try { if (oldGain) { oldGain.disconnect(); } } catch (e) {}
        }, 250);
        asrc = ns; again = ng;
        r.applied = true; r.passes += 1;
        r.correction_s = r4((r.correction_s || 0) + (when - off) - (sched.c - sched.m));
        sched = {c: when, m: off};
        rz.origin = origin; rz.at = t; rz.hold = []; rz.holdA = [];
        return true;
      }
      function rzApply(t) {
        const r = rz.row;
        r.frames = rz.d.length;
        if (r.frames < RZ_MIN) { rzClose('fewer than ' + RZ_MIN + ' frames were presented in the window'); return; }
        if (!asrc) { rzClose('the audio was not playing'); return; }
        const origin = mean(rz.d), a = mean(rz.a);
        let jit = 0;
        for (let i = 0; i < rz.d.length; i++) { jit = Math.max(jit, Math.abs(rz.d[i] - origin)); }
        r.window_jitter_s = r4(jit / 1000);
        r.target_lag_s = r4(rz.lag / 1000);
        // D-12 (Rust only): the audio is moved only by readings that held still and agree. The frames after the ramp
        // (their timing, and the audio clock read against the wall at each) and the frames the lag target was read
        // from must each spread no wider than RZ_UNSTABLE_MS, and the lag the target says the audio sat at must
        // agree with the delay the source was started with to within RZ_TARGET_MS (two independent readings of
        // one thing): otherwise the box was not presenting steadily, or the audio clock was not keeping the
        // wall's time, so the means cannot place the audio. It is left where it restarted and the row says so
        // (`applied: false`, the reason in `why`)
        const RZ_UNSTABLE_MS = 25, RZ_TARGET_MS = 25;
        let aj = 0;
        for (let i = 0; i < rz.a.length; i++) { aj = Math.max(aj, Math.abs(rz.a[i] - a) * 1000); }
        r.audio_spread_s = Math.ceil(aj * 10) / 10000;
        if (jit > RZ_UNSTABLE_MS || aj > RZ_UNSTABLE_MS) {
          rzClose('the frames after the ramp did not hold steady (spread ' + Math.round(Math.max(jit, aj)) + ' ms, over '
                  + RZ_UNSTABLE_MS + ' ms), so the audio was left where it restarted');
          return;
        }
        if (rz.spread !== null && rz.spread > RZ_UNSTABLE_MS) {
          rzClose('the frames before the ramp the lag target came from did not hold steady (spread ' + Math.round(rz.spread)
                  + ' ms, over ' + RZ_UNSTABLE_MS + ' ms), so the audio was left where it restarted');
          return;
        }
        if (rz.spread !== null && Math.abs(rz.lag - AU.delay * 1000) > RZ_TARGET_MS) {
          rzClose('the lag measured before the ramp (' + Math.round(rz.lag) + ' ms) is not the delay the audio was started with ('
                  + Math.round(AU.delay * 1000) + ' ms) within ' + RZ_TARGET_MS + ' ms, so the audio was left where it restarted');
          return;
        }
        rz.unstable = RZ_UNSTABLE_MS;
        if (rzMove(t, origin, a)) { rz.aref = a; }
      }
      function rzFrame(t) {
        const p = performance.now(), d = p - t * 1000;
        if (rz.at === null) {
          if (t >= rz.t + RZ_SKIP) { rz.d.push(d); rz.a.push(window.__iris_actx.currentTime - p / 1000); }
          if (t >= rz.t + RZ_END) { rzApply(t); }
        } else if (t <= rz.at + RZ_HOLD) {
          rz.hold.push(d - rz.origin); rz.holdA.push(window.__iris_actx.currentTime - p / 1000);
        } else if (rz.row.passes < RZ_PASSES && rz.hold.length >= RZ_MIN && Math.abs(mean(rz.hold)) > RZ_REDO_MS) {
          // D-12 (Rust only): the second move is gated as the first was: the held second's frames (their timing against the
          // line the audio was moved to) and the audio clock read against the wall at each must spread no wider than the
          // first move's limit; where they did not, the second move is not made, the first one stands (the audio WAS moved,
          // so the row stays `applied`) and the row says why. Both spreads are kept on the row for the host's bound.
          const hm = mean(rz.hold), am = mean(rz.holdA);
          let hs = 0, as2 = 0;
          for (let i = 0; i < rz.hold.length; i++) { hs = Math.max(hs, Math.abs(rz.hold[i] - hm)); }
          for (let i = 0; i < rz.holdA.length; i++) { as2 = Math.max(as2, Math.abs(rz.holdA[i] - am) * 1000); }
          rz.row.gate_frames_spread_s = Math.ceil(hs * 10) / 10000;
          rz.row.gate_audio_spread_s = Math.ceil(as2 * 10) / 10000;
          if (hs > rz.unstable || as2 > rz.unstable) {
            rz.row.why = 'the frames held after the move did not hold steady (spread ' + Math.round(Math.max(hs, as2)) + ' ms, over '
                         + rz.unstable + ' ms), so a second move was not made and the first one stands';
            rzClose(null);
          } else if (rzMove(t, rz.origin + hm, am)) {
            rz.aref = am;
          }
        } else {
          rzClose(null);
        }
      }
      const rec = new MediaRecorder(stream, {mimeType: cfg.mime});
      const chunks = [];
      rec.ondataavailable = function (e) { if (e.data && e.data.size) { chunks.push(e.data); } };
      const stopped = new Promise(function (r) { rec.onstop = r; });
      let started = !TRIM, seeking = false, lastSeek = -1, seekTries = 0, finishNow = null;
      // P7-40 review: THE OUTPUT'S OWN CLOCK, MEASURED. The output's time is the wall time the recorder was
      // RECORDING (Chrome's timestamps are contiguous across a pause), so each time the recorder starts or
      // resumes the page reads performance.now() less the wall time it spent paused and reports it with the
      // media time of the frame it is about to draw: `[mediaTime, output_seconds]`. The host turns each
      // pair into the output time of the span's own start. Nothing here reads a pixel.
      let w0 = null, pausedAt = null, pausedTotal = 0;
      function outNow() { return w0 === null ? 0 : (performance.now() - w0 - pausedTotal) / 1000; }
      v.onseeked = function () { seeking = false; };
      function draw(now, md) {
        S.mediaTime = md.mediaTime; S.presented += 1;
        const t = md.mediaTime;
        if (TRIM) {
          if (KE !== null && t >= KE) { v.pause(); if (finishNow) { finishNow(); } return; }
          const i = removedSpan(t);
          if (i >= 0) {
            S.skipped += 1;
            if (rec.state === 'recording') { rec.pause(); pausedAt = performance.now(); audioStop('a removed span began first'); }
            if (!seeking && RM[i][1] - t >= SEEKMIN) {
              seekTries = (lastSeek === i) ? seekTries + 1 : 1;
              lastSeek = i;
              if (seekTries <= 2) { seeking = true; S.seeks += 1; v.currentTime = RM[i][1]; }
            }
            if (!v.ended) { v.requestVideoFrameCallback(draw); }
            return;
          }
          if (!started) {
            rec.start(); started = true; w0 = performance.now();
            audioFrom(t);
            S.marks.push([t, 0]);
          } else if (rec.state === 'paused') {
            rec.resume();
            audioFrom(t);
            const n = performance.now();
            if (pausedAt !== null) { pausedTotal += n - pausedAt; pausedAt = null; }
            S.marks.push([t, (n - w0 - pausedTotal) / 1000]);
          }
        }
        if (RS.length) {
          // THE RATE: set when the first frame in a different stretch is presented, with the output's own
          // clock read at that frame (`outNow`) so the host can place the stretch exactly. The supplied audio
          // is NOT sped up (a pitch-shifted voice is wrong): it is stopped across a ramp and restarted at the
          // take time of the first frame after it and re-aligned once the frames settle (`rzApply`): the first
          // frame after a rate change is not a fair reference.
          const j = rampAt(t);
          if (!firstMarked && !TRIM) { firstMarked = true; S.marks.push([t, outNow()]); }
          if (AU && j < 0) {
            win.push([t, performance.now(), window.__iris_actx.currentTime]);
            if (win.length > 120) { win.shift(); }
          }
          if (j !== curRamp) {
            if (AU && j >= 0) { lagPre = lagFromWindow(); }
            curRamp = j;
            v.playbackRate = j >= 0 ? RS[j].s : 1;
            S.rate_changes += 1;
            S.marks.push([t, outNow()]);
            if (AU) { if (j >= 0) { audioStop('a ramp began first'); } else { audioFrom(t); rzOpen(t); } }
          }
          if (rz) { rzFrame(t); }
          if (j >= 0) { S.ramp_presented[j] += 1; }
        }
        paint(t); S.drawn += 1;
        if (!v.ended) { v.requestVideoFrameCallback(draw); }
      }
      v.requestVideoFrameCallback(draw);
      const ended = new Promise(function (r) { v.onended = r; finishNow = r; });
      if (!TRIM) { rec.start(); w0 = performance.now(); audioFrom(0); }
      S.state = 'running';
      await v.play();
      await ended;
      audioStop('the film ended first');
      rec.stop();
      await stopped;
      const blob = new Blob(chunks, {type: rec.mimeType});
      window.__iris_blob = blob;
      S.size = blob.size; S.mime = rec.mimeType; S.state = 'done';
    } catch (e) { S.state = 'failed'; S.error = String(e && e.message ? e.message : e); }
  })();
  return 'started';
})(%s)