
window.__iris = {decoded: 0, drawn: 0, pending: null, chunks: [], meta: [],
                 seq: 0, applied: 0, stale: 0, errors: 0, ripples: [], caption: null, caption_font: null,
                 card: null, card_font: null,
                 view: {x: 0, y: 0, w: 1, h: 1}, from: null, to: null,
                 move_t0: 0, move_ms: 0, marked: null, marked_decoded: -1,
                 zooms: 0, cards_shown: 0, captions_shown: 0,
                 caption_seq: 0, caption_painted: 0, card_seq: 0, card_painted: 0,
                 shield_seq: 0, shield_painted: 0,
                 shield: null, shield_font: null, shields_shown: 0,
                 stamps: [], trace: [], trace_capped: false,
                 // THE FILM'S GAPS (P7-34 slice B): when a card or the shield went up and down, and
                 // the stretches where no frame was decoded for @@GAP_MS@@ ms or more, all on THIS
                 // document's clock like the stamps; read once with the rest, before the recorder stops.
                 events: [], events_capped: false, card_on: false, shield_on: false, dialog_on: false,
                 dark: [], dark_capped: false, last_decode: null,
                 cur: null, seen: new Set()};
const c = document.createElement('canvas');
c.width = %(w)d; c.height = %(h)d;
document.body.style.margin = '0';
document.body.style.background = '#000';
document.body.appendChild(c);
const g = c.getContext('2d');
g.fillStyle = '#000'; g.fillRect(0, 0, c.width, c.height);
// THE CHANGE DETECTOR IS A DOWNSAMPLE, and it has to be: a full-frame
// getImageData at 1920x1080 is 2,073,600 pixels per comparison, on the same
// thread that is decoding and drawing the film. This is 64 wide and costs a
// couple of thousand.
// 128 RATHER THAN 64, MEASURED. Downsampling AVERAGES, so iris's
// full-resolution channel tolerance of 8 applied to an averaged image is not
// the same measurement, and the margin is what decides whether a real UI change
// survives it. On the fixture's own smallest change (a 20px line of green text
// on a 960x600 dark page) 64 leaves 17 cells over tolerance and 128 leaves 65,
// and the extra resolution costs nothing the clock can resolve (`getImageData`
// reads 0 to 0.015ms across runs at every size, unordered by size): the
// resolution is free at this scale and the margin is not.
const DW = 128, DH = Math.max(1, Math.round(128 * c.height / c.width));
const dc = document.createElement('canvas');
dc.width = DW; dc.height = DH;
const dg = dc.getContext('2d', {willReadFrequently: true});
// THE CURSOR HAS ITS OWN POSITION, SET BY TWO DOORS: a relayed frame (`push`,
// below) and `cursor`, which the recorder calls for every event a glide or a
// drag dispatches. It exists because a frame is the wrong carrier: a static page
// relays a couple a second, so a cursor that rode only on frames was drawn as
// one jump (P7-13). Calls arrive in the order they were sent, so the latest
// writer is the true position, and the rAF draws whatever is here.
window.__iris.cursor = function (x, y) {
  const s = window.__iris;
  s.cur = {x: x, y: y};
  // THE TIMELINE'S CURSOR TRACK (P7-34): `[ms since MediaRecorder.start(), x, y]` for every glide or
  // drag event the host pushed, on THIS document's clock like the stamps, so a sample's time is when the
  // compositor RAN the event and not a host guess. A repeat of the last position is not banked, and the
  // bank stops at its cap (and says so) rather than growing with the length of a take.
  if (s.t0 === undefined) { return; }
  const last = s.trace.length ? s.trace[s.trace.length - 1] : null;
  if (last && last[1] === x && last[2] === y) { return; }
  if (s.trace.length >= @@TRACE_CAP@@) { s.trace_capped = true; return; }
  s.trace.push([performance.now() - s.t0, x, y]);
};
// A FRAME IS DECODED TO AN `ImageBitmap` AND THE ONE IT REPLACES IS `close()`d, because the
// `new Image()` on a data URL this used to be kept about 590 MiB of a 5 s heavy take in Blink's image
// cache, keyed by the unique data URLs, which a forced GC does not free (P7-05: 902 MiB at 5 s, 724
// after a GC, 2474 MiB at 63 s of a dense page; the bitmap path is 441 unforced and flat at about
// 190 with the relay's 1 Hz GC). `mark()` and `_diffNow` copy pixels out of whatever `pending` is at
// the moment they run, and a bitmap is closed only in the callback that replaces it, so no reader
// can be holding a closed one.
//
// THE SEQUENCE GUARD IS REQUIRED. `fetch` then `createImageBitmap` is two promises, and they resolve
// out of order for 0 to 3 of about 165 frames: without the guard a stale frame overwrites a newer
// `pending` for one repaint, a visible flicker backwards. A dropped frame is counted in `stale`, NOT
// in `decoded`: `decoded` is the receipt that a frame became drawable, and `changedRect` waits on it.
window.__iris.push = function (url, x, y, down) {
  const s = window.__iris;
  // A NULL POSITION IS "THE POINTER HAS NO POSITION" (P6-32 S4): a live take's session pointer is None until something moves,
  // and the scripted take's frame-centre invention is NOT made for it. The cursor is left where it was (or not drawn).
  if (x !== null && y !== null) { s.cur = {x: x, y: y}; }
  const seq = ++s.seq;
  fetch(url).then(function (r) { return r.blob(); })
    .then(function (b) { return createImageBitmap(b); })
    .then(function (bm) {
      if (seq < s.applied) { s.stale++; bm.close(); return; }
      s.applied = seq;
      const old = s.pending;
      s.pending = {i: bm, x: x, y: y};
      s.decoded++;
      if (s.t0 !== undefined) {
        const dn = performance.now() - s.t0, dp = s.last_decode === null ? 0 : s.last_decode;
        if (dn - dp >= @@GAP_MS@@) {
          if (s.dark.length < 64) { s.dark.push([dp, dn]); } else { s.dark_capped = true; }
        }
        s.last_decode = dn;
      }
      if (old) { old.i.close(); }
    }, function () { s.errors++; });
  if (down && x !== null && y !== null) { s.ripples.push({x: x, y: y, at: performance.now()}); }
};
// A CLICK RIPPLE AT A POINT, NOW (P6-32 S4): a live take pushes it when the pointer LANDS for a click, so it opens where the
// press is and not where the hand happened to be on the next relayed frame (the scripted take's `down` flag, below).
window.__iris.ripple = function (x, y) {
  window.__iris.ripples.push({x: x, y: y, at: performance.now()});
};
// A SNAPSHOT TAKEN BEFORE A STEP, so `zoom.on: "changed"` has something to
// compare against. Returns false when there is no frame yet, which the caller
// reports rather than papering over: a zoom onto nothing is not a zoom.
window.__iris.mark = function () {
  const p = window.__iris.pending;
  if (!p) { window.__iris.marked = null; return false; }
  dg.drawImage(p.i, 0, 0, DW, DH);
  window.__iris.marked = dg.getImageData(0, 0, DW, DH).data.slice();
  // THE DECODE COUNT AT THE MARK, so `changedRect` can tell a frame that
  // arrived after the step from the one it is holding. `push` decodes
  // asynchronously (`fetch` then `createImageBitmap`), so a frame relayed is not a frame drawable,
  // and diffing without this compares an image against itself.
  window.__iris.marked_decoded = window.__iris.decoded;
  return true;
};
window.__iris.changedRect = function (tol, waitMs) {
  return new Promise(function (res) {
    const started = performance.now();
    (function poll() {
      if (window.__iris.decoded > window.__iris.marked_decoded ||
          performance.now() - started >= waitMs) {
        res(window.__iris._diffNow(tol));
        return;
      }
      requestAnimationFrame(poll);
    })();
  });
};
window.__iris._diffNow = function (tol) {
  const prev = window.__iris.marked, p = window.__iris.pending;
  if (!prev || !p) { return null; }
  dg.drawImage(p.i, 0, 0, DW, DH);
  const cur = dg.getImageData(0, 0, DW, DH).data;
  let x0 = 1e9, y0 = 1e9, x1 = -1, y1 = -1;
  for (let y = 0; y < DH; y++) {
    for (let x = 0; x < DW; x++) {
      const o = (y * DW + x) * 4;
      if (Math.abs(cur[o] - prev[o]) > tol ||
          Math.abs(cur[o + 1] - prev[o + 1]) > tol ||
          Math.abs(cur[o + 2] - prev[o + 2]) > tol) {
        if (x < x0) x0 = x; if (x > x1) x1 = x;
        if (y < y0) y0 = y; if (y > y1) y1 = y;
      }
    }
  }
  if (x1 < 0) { return null; }
  return [x0 / DW, y0 / DH, (x1 - x0 + 1) / DW, (y1 - y0 + 1) / DH];
};
// THE FONT IS SIZED ONCE, WHEN THE TEXT IS SET, never per frame. The fit loop
// is a `measureText` per candidate size and the rAF runs at 60Hz on the same
// thread as the decode.
function fitFont(text, maxWidth, startPx) {
  let size = startPx;
  while (size > 9) {
    g.font = size + 'px sans-serif';
    if (g.measureText(text).width <= maxWidth) { break; }
    size -= 1;
  }
  return size + 'px sans-serif';
}
// `*_shown` COUNTS WHAT A FRAME PAINTED, NOT WHAT WAS SENT (P6-20, V-07): a command only bumps the
// sequence, and the draw function below turns a new sequence into one count the first time it
// draws it. A caption set and replaced inside one animation frame was never on the film and is not
// counted; the host's own `direction.captions` is the count of SENDS.
window.__iris.setCaption = function (text) {
  if (text) { window.__iris.caption_seq++; }
  window.__iris.caption = text;
  window.__iris.caption_font = text
    ? fitFont(text, c.width * (1 - 2 * %(cap_margin)f),
              Math.round(c.height * %(cap_band)f * 0.42))
    : null;
};
// A CARD OR THE SHIELD GOING UP OR DOWN, banked on the compositor's clock when this command RAN: only a
// change is banked (a repeat of `null` is not an event), and the bank stops at its cap and says so.
function bankEvent(kind, on) {
  const s = window.__iris;
  if (s[kind + '_on'] === on) { return; }
  s[kind + '_on'] = on;
  if (s.t0 === undefined) { return; }
  if (s.events.length >= 256) { s.events_capped = true; return; }
  s.events.push([kind, on ? 1 : 0, performance.now() - s.t0]);
}
window.__iris.setCard = function (text) {
  bankEvent('card', !!text);
  if (text) { window.__iris.card_seq++; }
  window.__iris.card = text;
  window.__iris.card_font = text
    ? fitFont(text, c.width * 0.84, Math.round(c.height * 0.11))
    : null;
};
// THE SHIELD IS NOT DIRECTION and is drawn last, over everything. A caption
// or a card can be switched off with `--no-direction`; this cannot, because it
// is what stands between a real password and a published file. The relay has
// already stopped forwarding by the time this is set: the card is what a viewer
// sees INSTEAD of a held stale frame, not what hides a live one.
window.__iris.setShield = function (text) {
  bankEvent('shield', !!text);
  if (text) { window.__iris.shield_seq++; }
  window.__iris.shield = text;
  window.__iris.shield_font = text
    ? fitFont(text, c.width * 0.84, Math.round(c.height * 0.09))
    : null;
};
// A JAVASCRIPT DIALOG HELD ON THE PAGE (P6-32 S3), banked like a card or the shield: the page cannot paint while
// one is open, so the film holds its last frame, and a live take names that stretch `dialog` rather than leaving
// it to read as a page that stood still. Drawn as nothing; it only marks the film.
window.__iris.setDialog = function (on) {
  bankEvent('dialog', !!on);
};
window.__iris.setView = function (rect, seconds) {
  const v = window.__iris.view;
  window.__iris.from = {x: v.x, y: v.y, w: v.w, h: v.h};
  window.__iris.to = rect;
  window.__iris.move_t0 = performance.now();
  window.__iris.move_ms = Math.max(0, seconds) * 1000;
  if (rect.w < 0.999) { window.__iris.zooms++; }
  return true;
};
function ease(t) {
  return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
}
function advance(now) {
  const s = window.__iris;
  if (!s.to) { return s.view; }
  const span = s.move_ms;
  const k = span <= 0 ? 1 : Math.min(1, Math.max(0, (now - s.move_t0) / span));
  if (k >= 1) { s.view = s.to; s.to = null; return s.view; }
  const e = ease(k), a = s.from, b = s.to;
  s.view = {x: a.x + (b.x - a.x) * e, y: a.y + (b.y - a.y) * e,
            w: a.w + (b.w - a.w) * e, h: a.h + (b.h - a.h) * e};
  return s.view;
}
const CURSOR = %(cursor)s;
// THE CURSOR AND THE RIPPLES LIVE IN THE PAGE'S COORDINATES AND THE SHOT MAY
// BE A CROP OF IT. Drawing them unmapped puts the hand somewhere the button is
// not the moment a zoom starts, which is the one thing a viewer would notice.
function mapX(v, x) { return ((x / c.width) - v.x) / v.w * c.width; }
function mapY(v, y) { return ((y / c.height) - v.y) / v.h * c.height; }
function scaleOf(v) { return 1 / Math.max(v.w, 1e-6); }
function drawCursor(v, x, y) {
  if (CURSOR === 'none' || x === null || y === null || x === undefined || y === undefined) return;
  const px = mapX(v, x), py = mapY(v, y), k = scaleOf(v);
  g.save();
  g.translate(px, py); g.scale(k, k);
  if (CURSOR === 'ring') {
    g.strokeStyle = 'rgba(255,255,255,0.95)'; g.lineWidth = 3 / k;
    g.beginPath(); g.arc(0, 0, 11, 0, 6.284); g.stroke();
    g.strokeStyle = 'rgba(0,0,0,0.55)'; g.lineWidth = 1.5 / k;
    g.beginPath(); g.arc(0, 0, 12.5, 0, 6.284); g.stroke();
  } else if (CURSOR === 'dot') {
    g.fillStyle = 'rgba(255,255,255,0.95)';
    g.beginPath(); g.arc(0, 0, 7, 0, 6.284); g.fill();
    g.strokeStyle = 'rgba(0,0,0,0.55)'; g.lineWidth = 1.5 / k;
    g.beginPath(); g.arc(0, 0, 7, 0, 6.284); g.stroke();
  } else {
    g.fillStyle = 'rgba(255,255,255,0.98)';
    g.strokeStyle = 'rgba(0,0,0,0.7)'; g.lineWidth = 1.2 / k;
    g.beginPath();
    g.moveTo(0, 0); g.lineTo(0, 18); g.lineTo(5, 13.5);
    g.lineTo(8.5, 20.5); g.lineTo(11, 19.3);
    g.lineTo(7.6, 12.4); g.lineTo(13, 12.2);
    g.closePath(); g.fill(); g.stroke();
  }
  g.restore();
}
function drawRipples(v, now) {
  const keep = [];
  for (const r of window.__iris.ripples) {
    const age = (now - r.at) / 450.0;
    if (age >= 1) continue;
    keep.push(r);
    const k = scaleOf(v);
    g.save();
    g.strokeStyle = 'rgba(255,255,255,' + (0.8 * (1 - age)).toFixed(3) + ')';
    g.lineWidth = 3;
    g.beginPath();
    g.arc(mapX(v, r.x), mapY(v, r.y), (10 + age * 30) * k, 0, 6.284);
    g.stroke();
    g.restore();
  }
  window.__iris.ripples = keep;
}
function drawCaption() {
  const t = window.__iris.caption;
  if (!t) return;
  if (window.__iris.caption_painted !== window.__iris.caption_seq) {
    window.__iris.caption_painted = window.__iris.caption_seq; window.__iris.captions_shown++;
  }
  const h = c.height * %(cap_band)f, y = c.height - h;
  g.save();
  g.fillStyle = 'rgba(0,0,0,0.62)';
  g.fillRect(0, y, c.width, h);
  g.fillStyle = '#ffffff';
  g.font = window.__iris.caption_font;
  g.textBaseline = 'middle'; g.textAlign = 'left';
  g.fillText(t, c.width * %(cap_margin)f, y + h / 2);
  g.restore();
}
function drawShield() {
  const t = window.__iris.shield;
  if (!t) return;
  if (window.__iris.shield_painted !== window.__iris.shield_seq) {
    window.__iris.shield_painted = window.__iris.shield_seq; window.__iris.shields_shown++;
  }
  g.save();
  g.fillStyle = '#101317'; g.fillRect(0, 0, c.width, c.height);
  g.fillStyle = '#8b949e';
  g.font = window.__iris.shield_font;
  g.textBaseline = 'middle'; g.textAlign = 'center';
  g.fillText(t, c.width / 2, c.height / 2);
  g.restore();
}
function drawCard() {
  const t = window.__iris.card;
  if (!t) return;
  if (window.__iris.card_painted !== window.__iris.card_seq) {
    window.__iris.card_painted = window.__iris.card_seq; window.__iris.cards_shown++;
  }
  g.save();
  g.fillStyle = '#0b0d10'; g.fillRect(0, 0, c.width, c.height);
  g.fillStyle = '#ffffff';
  g.font = window.__iris.card_font;
  g.textBaseline = 'middle'; g.textAlign = 'center';
  g.fillText(t, c.width / 2, c.height / 2);
  g.restore();
}
(function raf(now) {
  const at = now || performance.now();
  const v = advance(at);
  const p = window.__iris.pending;
  // A FRAME IS PAINTED WHETHER OR NOT ONE HAS ARRIVED, and this branch is
  // BELT rather than braces: measured 2026-09-04, `about:blank` sends one
  // screencast frame before any navigation, so `pending` is already set by the
  // time a title card goes up (relayed=1, decoded=1, drawn climbing at 60Hz)
  // and this arm is not reached on today's path. An earlier comment here
  // claimed a title card "was a black rectangle" without it; that cause was
  // asserted while designing and never observed, and an adversarial review
  // found the branch inert, which is the tell. What actually puts a card on
  // screen is `drawCard()` being called unconditionally below, outside the
  // `if (p)`.
  if (p) {
    const iw = p.i.width || c.width, ih = p.i.height || c.height;
    g.drawImage(p.i, v.x * iw, v.y * ih, v.w * iw, v.h * ih,
                0, 0, c.width, c.height);
    drawRipples(v, at);
    const cur = window.__iris.cur || {x: p.x, y: p.y};
    drawCursor(v, cur.x, cur.y);
    // WHAT WAS PAINTED, not what was sent: distinct positions the ring or dot
    // was really drawn at, so the sidecar can say a glide was a glide.
    if (CURSOR !== 'none' && cur.x !== null && cur.y !== null && window.__iris.seen.size < 20000) {
      window.__iris.seen.add(Math.round(cur.x) + ',' + Math.round(cur.y));
    }
    window.__iris.drawn++;
  } else {
    g.fillStyle = '#000'; g.fillRect(0, 0, c.width, c.height);
  }
  // OUTSIDE THE `if (p)`, so a card and a caption do not depend on a frame
  // having arrived. Immaterial today for the reason above, and the structure
  // that stays correct if the ordering ever changes. Stated rather than
  // claimed: no test can currently tell the two placements apart.
  drawCaption();
  drawCard();
  drawShield();
  requestAnimationFrame(raf);
})();
window.__iris.stream = c.captureStream(%(fps)d);
// THE QUALITY ASK (P7-35): `window.__irisRec` is `{videoBitsPerSecond: n}` or `{}`, set by the host in the
// same call, so the options object is the mime type plus only what a caller asked for.
window.__iris.rec = new MediaRecorder(window.__iris.stream,
                                      Object.assign({mimeType: %(mime)s}, window.__irisRec || {}));
window.__iris.rec.ondataavailable = function (e) {
  window.__iris.meta.push({at: Math.round(performance.now()), size: e.data.size});
  window.__iris.chunks.push(e.data);
};
window.__iris.t0 = performance.now();
// A STEP BOUNDARY (P6-20): `[n, kind, ms since MediaRecorder.start()]` on THIS document's clock, the
// same clock `wall_ms` and the film's frame times are on. Banked here and read once after the take;
// the host sends it with `send_no_wait` and never waits, so it cannot touch the page under test.
window.__iris.stamp = function (n, kind) {
  const s = window.__iris;
  // `decoded` rides with each stamp (P7-34): frames that had become drawable by then, so a step's motion
  // is a difference of two receipts and not a count of sends.
  if (s.stamps.length < @@STAMP_CAP@@) { s.stamps.push([n, kind, performance.now() - s.t0, s.decoded]); }
};
window.__iris.rec.start(%(timeslice)s);
[window.__iris.rec.state, c.width, c.height];
