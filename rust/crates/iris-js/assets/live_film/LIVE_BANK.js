({marks: window.__iris.live.marks, marks_capped: !!window.__iris.live.marks_capped,
                  busy: window.__iris.live.busy, busy_capped: !!window.__iris.live.busy_capped,
                  busy_over: window.__iris.live.busy_over,
                  busy_open: window.__iris.live.busy_since,
                  capped: window.__iris.live.capped, capped_at: window.__iris.live.capped_at,
                  produced: window.__iris.live.produced,
                  now: performance.now() - window.__iris.t0})