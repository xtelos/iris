({events: window.__iris.events, events_capped: !!window.__iris.events_capped,
                 dark: window.__iris.dark, dark_capped: !!window.__iris.dark_capped,
                 last_decode: window.__iris.last_decode,
                 now: performance.now() - window.__iris.t0,
                 origin: performance.timeOrigin + window.__iris.t0})