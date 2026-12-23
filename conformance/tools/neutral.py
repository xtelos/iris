"""The neutral profile files the cases of this suite seed (iris ships no profile and no flow).

iris ships no profile; every profile is a file in the user's config directory. So a case that needs "a profile that signs in", "a remote profile",
"a profile that starts a dev server" or "a plain local profile" seeds one, in the case's own private config, under a sample name:

  * `remote-demo`: a REMOTE profile file (format 2: `host` on a `.test` name, `scheme` https, `"remote": true`, a `login`), the base of every sandbox copy (`remote-demo@p5`).
    Its sign-in is the flow `remote-demo-login.json` and the credential key `remote-demo-dev`, on the route `/signin/`.
  * `demo-serve`: a LOCAL profile file with a `start` (`npm run dev`, port 4321), whose checkout a case seeds under `$HOME/demo-serve`.
  * `demo`: a plain local profile file (format 1: data only), port 8100.

A profile file that uses a power (`start`, a remote `host`, `login`) is judged by the guard (a profiles directory and a file nobody else can write): the harness makes every directory
it seeds 0700, and the files here are written 0600 (`state.modes`).
"""
import json

REMOTE = "remote-demo"
DEV = "remote-demo.example.test"
SIGNIN_ROUTE = "/signin/"
SIGNIN_ROUTE_2 = "/signin/#second"
FLOW = "remote-demo-login.json"
CRED = "remote-demo-dev"
SERVE = "demo-serve"
LOCAL = "demo"
LOCAL_PORT = 8100

PROFILES = "$CFG/iris/profiles"

REMOTE_DOC = {"format": 2, "name": REMOTE, "port": 443, "routes": [SIGNIN_ROUTE, SIGNIN_ROUTE_2], "scheme": "https", "host": DEV, "remote": True, "settle": 15,
              "login": {"route": SIGNIN_ROUTE, "flow": FLOW, "cred": CRED}}
SERVE_DOC = {"format": 2, "name": SERVE, "port": 4321, "routes": ["/"], "start": "npm run dev"}
LOCAL_DOC = {"format": 1, "name": LOCAL, "port": LOCAL_PORT, "routes": ["/", "/about"]}


def put(state, name, doc):
    """Add the profile file `name` (a JSON document, mode 0600) to a case's `state`, and return the state."""
    path = "%s/%s.json" % (PROFILES, name)
    state.setdefault("files", {})[path] = {"json": doc}
    state.setdefault("modes", {})[path] = "600"
    return state


def with_remote(state=None):
    return put(state if state is not None else {}, REMOTE, REMOTE_DOC)


def with_serve(state=None):
    return put(state if state is not None else {}, SERVE, SERVE_DOC)


def with_local(state=None):
    return put(state if state is not None else {}, LOCAL, LOCAL_DOC)


def sandbox_json(port="$FIXTURE_PORT", spki="$FIXTURE_SPKI", ca="$FIXTURE_CA"):
    """`$CFG/iris/sandboxes.json` text: one sandbox `p5`, a copy of the remote profile file, the remote host's name mapped to the loopback address."""
    return json.dumps({"p5": {"base": REMOTE, "port": port, "connect": "127.0.0.1", "ca_file": ca, "spki": spki}}).replace('"%s"' % "$FIXTURE_PORT", "$FIXTURE_PORT")
