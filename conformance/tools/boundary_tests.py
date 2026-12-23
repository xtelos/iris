#!/usr/bin/env python3
"""P8-10: derive the tests that already drive iris at the process boundary, by a stated rule, from the source alone.

    python3 conformance/tools/boundary_tests.py                 # print the counts
    python3 conformance/tools/boundary_tests.py --write         # rewrite conformance/boundary/tests.json
    python3 conformance/tools/boundary_tests.py --check         # exit 1 if the committed list differs from the source
    python3 conformance/tools/boundary_tests.py --loader-check  # compare the static enumeration with unittest discovery

THE RULE (it is R6 section 1's, rebuilt; the classifier of that report was in /tmp and is gone). It is static (`ast`), so it
needs no browser and imports no test module.

  1. ENUMERATE. Every `tests/test_*.py` module-level class that is a `unittest.TestCase` (a base named `TestCase`, or a base
     that resolves, by name inside the module or by a `from tests.x import Y`, to such a class). A test is `test*` method of
     the class or any base inside `tests/`, so an inherited method is one more test with its own id, exactly as the loader
     counts it (`--loader-check` runs `unittest` discovery and compares the id sets).
  2. SIGNALS. For the test function, its decorators, the class's `setUp`/`setUpClass`/decorators, every `self.helper` method of
     its classes, every module-level helper it names and every helper imported from another `tests/` module (closed to depth
     6), collect:
       SPAWN      a `subprocess` call that names `iris.cli`, `bin/iris`, `'iris'`, `'mcp'`, SHIM, IRIS_BIN, IRIS_CLI ...
       INPROC_CLI `cli.main(` or `run_cli(`
       INPROC_MCP `mcp_server.handle|_call|serve|run|_serve_fd`
       PATCH      `mock.patch` / `patch.object` of an iris name (a patch of `os.environ` or of `tempfile.tempdir` alone is
                  boundary-compatible: both are the environment a case sets)
       FAKE       Mock, MagicMock, a name with Fake or Stub, SimpleNamespace
       PRIV       `<iris module>._x`, or a private name imported from iris
       PRIVATTR   `obj._x` on anything but self, cls, os, sys
       RAWBROWSER `Browser(`, `session.live(`, `.evaluate(`, a raw CDP send, `.probe(`
       SRC        `ast.parse`, `inspect.getsource`, tokenize, or opening a `.py` path
  3. CLASSES, first match wins:
       META module (gate slices, gotcha index, environ guard, sweep copy, safety contract, cut procs scope)   -> not boundary
       SRC                                                                                                     -> not boundary
       SPAWN and no iris patch                                  -> `a` (`a-peeks` if also PRIV, FAKE, RAWBROWSER or PRIVATTR)
       INPROC_CLI or INPROC_MCP, no iris patch, no PRIV/FAKE    -> `a2` (`a2-peeks` if also RAWBROWSER or PRIVATTR)
       anything else                                            -> not boundary
  The boundary list is the four classes `a`, `a-peeks`, `a2`, `a2-peeks`. A test that PATCHES an iris name (a seam, a fake
  clock, a raised error) is a white-box test and is NOT on the list: it needs P8-11's stand-in or P8-13's seam. A patch made ONLY by the
  class's `setUp` does not disqualify a test whose own body spawns the process (a patch in this process cannot reach a child), and the
  spawn patterns include a module constant built as `os.path.join(REPO, "bin", "iris")` (review P8-10 round 1, MED-6: the list of 946 of
  2026-11-15 became 952 with `tests/test_hold_flush.py` x2, `tests/test_shim.py` x3 and `tests/test_after.py` x1).

The list is `conformance/boundary/tests.json`; `conformance/LEDGER-P8-10.json` maps each id on it to a case or a drop reason.
"""
import ast
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LIST_PATH = os.path.join(ROOT, "conformance", "boundary", "tests.json")

SPAWN_RE = re.compile(r"iris\.cli|bin/iris|['\"]bin['\"],\s*['\"]iris['\"]|['\"]iris['\"]|['\"]mcp['\"]|SHIM|IRIS_BIN|IRIS_CLI|_iris_argv|iris_cmd|CLI\b")
SRC_CALL_RE = re.compile(r"\bast\.parse\b|inspect\.getsource|getsourcelines|tokenize\.|\bast\.walk\b")
FAKE_RE = re.compile(r"Mock\b|MagicMock|Fake|Stub|SimpleNamespace")
RAW_RE = re.compile(r"\bBrowser\(|session\.live\(|\.evaluate\(|\.send\(['\"](Runtime|DOM|Page|Input|Emulation|Target|Network)"
                    r"|\bb\.navigate\(|\.probe\(")
BROWSER_RE = re.compile(r"\bBrowser\(|RealBinary|browser\.launch|Browser\.start|\.start_browser|_Chrome\b|open_session|session\.open\(")
META_MODULES = {"tests.test_gate_slices", "tests.test_gotcha_index", "tests.test_environ_guard", "tests.test_sweep_copy",
                "tests.test_safety_contract", "tests.test_cut_procs_scope"}
CONTEXT_METHODS = {"setUp", "setUpClass", "asyncSetUp", "_callSetUp"}
#: ids the loader finds that no source walk can: a class built in a function or tests added with `setattr` in a loop. All are
#: probe-level readers (`worlds.probe` on hostile pages, `clipping` on a no-document page), none drives the CLI or MCP.
DYNAMIC_PREFIXES = ("tests.test_worlds.TestAHostilePageCannotHideAPlantedDefect.", "tests.test_worlds.TestEveryProbeFamilyIgnoresAHostilePage.",
                    "tests.test_clipping._no_document_cases.")
BOUNDARY = ("a", "a-peeks", "a2", "a2-peeks")

_ast = {}


def tree_of(path):
    if path not in _ast:
        with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
            src = fh.read()
        _ast[path] = (ast.parse(src), src)
    return _ast[path]


_seg_lines = {}


def seg(src, node):
    lines = _seg_lines.get(id(src))
    if lines is None:
        lines = _seg_lines[id(src)] = (src, src.encode("utf-8").split(b"\n"))
    lines = lines[1]
    try:
        l0, l1 = node.lineno - 1, node.end_lineno - 1
        if l0 == l1:
            return lines[l0][node.col_offset:node.end_col_offset].decode("utf-8", "replace")
        out = [lines[l0][node.col_offset:]] + lines[l0 + 1:l1] + [lines[l1][:node.end_col_offset]]
        return b"\n".join(out).decode("utf-8", "replace")
    except (AttributeError, IndexError, TypeError):
        return ""


def iris_aliases(tree):
    al = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "iris":
            for a in node.names:
                al.add(a.asname or a.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.name.startswith("iris"):
                    al.add(a.asname or a.name.split(".")[0])
    return al


def iris_private_imports(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("iris"):
            for a in node.names:
                if a.name.startswith("_"):
                    names.add(a.asname or a.name)
    return names


_ls = {}


def local_signals(node, al, priv_imports, src):
    k = id(node)
    if k not in _ls:
        _ls[k] = (node, _local_signals(node, al, priv_imports, src))
    return _ls[k][1]


def _local_signals(node, al, priv_imports, src):
    text = seg(src, node)
    s = set()
    if SRC_CALL_RE.search(text):
        s.add("SRC")
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            ftxt = seg(src, sub.func)
            ctext = seg(src, sub)
            if re.search(r"subprocess\.(run|Popen|check_output|check_call|call)|\bPopen\b", ftxt):
                if SPAWN_RE.search(ctext):
                    s.add("SPAWN")
            if re.search(r"(^|\.)main$", ftxt) and "cli" in ftxt or ftxt.endswith("run_cli"):
                s.add("INPROC_CLI")
            if re.search(r"mcp_server\.(handle|_call|serve|run|_serve_fd)$", ftxt):
                s.add("INPROC_MCP")
            if ftxt.endswith(("patch", "patch.object", "patch.dict", "patch.multiple")):
                first = seg(src, sub.args[0]) if sub.args else ""
                if ftxt.endswith("patch.dict") and "environ" in (first or ""):
                    s.add("PATCH_ENV")
                elif ftxt.endswith("patch.object") and (first or "").split(".")[0] == "tempfile":
                    s.add("PATCH_ENV")   # `tempfile.tempdir` is TMPDIR, which a case sets
                elif ftxt.endswith("patch.object"):
                    root = (first or "").split(".")[0]
                    s.add("PATCH_IRIS" if (root in al or "iris" in (first or "")) else "PATCH_OTHER")
                elif first and re.match(r"['\"]iris", first):
                    s.add("PATCH_IRIS")
                elif first and re.match(r"['\"](os|time|subprocess|shutil|sys|socket|select)\b", first):
                    s.add("PATCH_STDLIB")
                else:
                    s.add("PATCH_OTHER")
            if re.search(r"(open|read_text|read_bytes)$", ftxt) and re.search(r"\.py['\"]|['\"]iris/|IRIS_DIR|PKG|SRC|source", ctext):
                s.add("SRC")
        elif isinstance(sub, (ast.Assign, ast.AugAssign)):
            targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
            for t in targets:
                if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id in al:
                    s.add("PATCH_IRIS")
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id in al:
            if sub.attr.startswith("_") and not sub.attr.startswith("__") \
                    and not (sub.value.id == "mcp_server" and sub.attr in ("_call", "_answer")):
                s.add("PRIV")
        elif isinstance(sub, ast.Attribute) and sub.attr.startswith("_") and not sub.attr.startswith("__") \
                and not (isinstance(sub.value, ast.Name) and sub.value.id in ("self", "cls", "os", "sys")):
            s.add("PRIVATTR")
        if isinstance(sub, ast.Name) and sub.id in priv_imports:
            s.add("PRIV")
    if FAKE_RE.search(text):
        s.add("FAKE")
    if RAW_RE.search(text):
        s.add("RAWBROWSER")
    if BROWSER_RE.search(text) or (re.search(r"chrome_shell\(\)", text) and "SkipTest" in text):
        s.add("BROWSER_REF")
    return s


_tables = {}


def module_table(path):
    if path in _tables:
        return _tables[path]
    tree, src = tree_of(path)
    al = iris_aliases(tree)
    pi = iris_private_imports(tree)
    table, imports = {}, {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("tests"):
            if node.module == "tests":
                for a in node.names:
                    imports[a.asname or a.name] = ("MOD", "tests/%s.py" % a.name)
            else:
                mp = node.module.replace(".", "/") + ".py"
                for a in node.names:
                    imports[a.asname or a.name] = (mp, a.name)
        if isinstance(node, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)):
            refs = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)}
            table[node.name] = (node, local_signals(node, al, pi, src), refs)
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    sig = {"SPAWNCONST"} if re.search(r"iris\.cli|bin/iris|['\"]bin['\"],\s*['\"]iris['\"]|['\"]mcp['\"]", seg(src, node)) else set()
                    table[t.id] = (node, sig, set())
    _tables[path] = (table, imports, al, pi, src, tree)
    return _tables[path]


_closure = {}


def closed(path, name, depth=0, seen=None):
    key = (path, name)
    if key in _closure:
        return _closure[key]
    seen = seen or set()
    if key in seen or depth > 6 or not os.path.exists(os.path.join(ROOT, path)):
        return set()
    seen.add(key)
    table, imports = module_table(path)[:2]
    out = set()
    if name in table:
        _node, sig, refs = table[name]
        out |= sig
        for r in refs:
            if r == name:
                continue
            if r in table:
                out |= closed(path, r, depth + 1, seen)
            elif r in imports and imports[r][0] != "MOD":
                out |= closed(imports[r][0], imports[r][1], depth + 1, seen)
    elif name in imports and imports[name][0] != "MOD":
        out |= closed(imports[name][0], imports[name][1], depth + 1, seen)
    _closure[key] = out
    return out


_rs = {}


def refs_signals(path, node):
    k = id(node)
    if k not in _rs:
        _rs[k] = (node, _refs_signals(path, node))
    return _rs[k][1]


def _refs_signals(path, node):
    table, imports = module_table(path)[:2]
    out = set()
    for r in {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)}:
        if r in table:
            out |= closed(path, r)
        elif r in imports and imports[r][0] != "MOD":
            out |= closed(imports[r][0], imports[r][1])
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in imports and imports[n.value.id][0] == "MOD":
            out |= closed(imports[n.value.id][1], n.attr)
    return out


# ---- static enumeration -----------------------------------------------------------------------------------------------

def module_name(path):
    if path.startswith("conformance/tests/"):
        # the harness's own tests moved here at the cutover; a test keeps the id it had at the freeze (the ledger is keyed by it), so the module reads as `tests.test_x`
        path = "tests/" + path[len("conformance/tests/"):]
    return path[:-3].replace("/", ".")


def locate(path, name, hops=0):
    """(path, name) of the module that DEFINES class `name`, following `from tests.x import name` re-exports."""
    tree, _src = tree_of(path)
    for n in tree.body:
        if isinstance(n, ast.ClassDef) and n.name == name:
            return path, name
    imports = module_table(path)[1]
    if hops < 6 and name in imports and imports[name][0] != "MOD" and os.path.exists(os.path.join(ROOT, imports[name][0])):
        return locate(imports[name][0], imports[name][1], hops + 1)
    return None


def class_node(path, name):
    where = locate(path, name)
    if where is None:
        return None
    for n in tree_of(where[0])[0].body:
        if isinstance(n, ast.ClassDef) and n.name == where[1]:
            return n
    return None


def resolve_base(path, base):
    """(path, ClassDef name) of a base expression naming a class in tests/, else None; ('unittest', 'TestCase') for TestCase."""
    _src = tree_of(path)[1]
    text = seg(_src, base)
    if text.endswith("TestCase") or text.endswith("IsolatedAsyncioTestCase"):
        return ("unittest", "TestCase")
    name = text.split(".")[-1]
    if class_node(path, text) is not None:
        return (path, text)
    imports = module_table(path)[1]
    if text in imports and imports[text][0] != "MOD":
        return (imports[text][0], imports[text][1])
    if "." in text:
        head = text.split(".")[0]
        if head in imports and imports[head][0] == "MOD":
            return (imports[head][1], name)
    return None


def mro_of(path, name, depth=0):
    """(chain, is_testcase): the (path, name) chain, class first (depth-first over every base that resolves to a class in
    tests/, mixins included; enough for this tree), and whether any base reaches `unittest.TestCase`."""
    if depth > 8:
        return [], False
    node = class_node(path, name)
    if node is None:
        return [], False
    path, name = locate(path, name)
    chain = [(path, name)]
    is_tc = False
    for b in node.bases:
        r = resolve_base(path, b)
        if r is None:
            continue
        if r[0] == "unittest":
            is_tc = True
            continue
        sub, sub_tc = mro_of(r[0], r[1], depth + 1)
        is_tc = is_tc or sub_tc
        for item in sub:
            if item not in chain:
                chain.append(item)
    return chain, is_tc


def enumerate_tests():
    rows = []
    # `tests/` and, since the cutover, `conformance/tests/` (the harness's own tests moved there: `module_name` keeps their old ids)
    modules = [("tests/" + fn) for fn in sorted(os.listdir(os.path.join(ROOT, "tests")))] + \
              [("conformance/tests/" + fn) for fn in sorted(os.listdir(os.path.join(ROOT, "conformance", "tests")))]
    for path in modules:
        fn = os.path.basename(path)
        if not (fn.startswith("test_") and fn.endswith(".py")):
            continue
        tree, _src = tree_of(path)
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            chain, is_tc = mro_of(path, node.name)
            if not is_tc:
                continue
            seen = set()
            for cpath, cname in chain:
                cn = class_node(cpath, cname)
                for item in cn.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test") \
                            and item.name not in seen:
                        seen.add(item.name)
                        rows.append({"id": "%s.%s.%s" % (module_name(path), node.name, item.name), "module": module_name(path),
                                     "cls": node.name, "method": item.name, "def": "%s:%d" % (cpath, item.lineno),
                                     "_chain": chain, "_fn": item, "_defpath": cpath})
    return rows


def signals_of(row):
    path0, fnode = row["_defpath"], row["_fn"]
    _t, _i, al, pi, src, _tree = module_table(path0)
    class_helpers, ctx = {}, set()
    for cpath, cname in row["_chain"]:
        cn = class_node(cpath, cname)
        _t2, _i2, al2, pi2, src2, _tr = module_table(cpath)
        for d in cn.decorator_list:
            ctx |= local_signals(d, al2, pi2, src2)
        for b in cn.bases:
            if re.search(r"RealBinary|_Chrome|FpBase|SessionStateMixin", seg(src2, b)):
                ctx.add("BASE:BROWSER")
        for n in cn.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if n.name in CONTEXT_METHODS:
                    ctx |= local_signals(n, al2, pi2, src2) | refs_signals(cpath, n)
                elif not n.name.startswith("test"):
                    class_helpers.setdefault(n.name, (n, cpath))

    def helper_closure(node, depth=0, seen=None):
        seen = seen if seen is not None else set()
        out = set()
        if depth > 4:
            return out
        for a in ast.walk(node):
            if isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name) and a.value.id in ("self", "cls") \
                    and a.attr in class_helpers and a.attr not in seen:
                seen.add(a.attr)
                hn, hf = class_helpers[a.attr]
                _t3, _i3, al3, pi3, src3, _tr3 = module_table(hf)
                out |= local_signals(hn, al3, pi3, src3) | refs_signals(hf, hn) | helper_closure(hn, depth + 1, seen)
        return out

    method = local_signals(fnode, al, pi, src) | refs_signals(path0, fnode) | helper_closure(fnode)
    for d in fnode.decorator_list:
        method |= local_signals(d, al, pi, src)
    return method, method | ctx


def classify(row, method, sig):
    spawn = bool({"SPAWN", "SPAWNCONST"} & sig)
    inproc = bool({"INPROC_CLI", "INPROC_MCP"} & method)
    patched = bool({"PATCH_IRIS", "PATCH_OTHER"} & sig)
    if patched and not ({"PATCH_IRIS", "PATCH_OTHER"} & method) and {"SPAWN", "SPAWNCONST"} & method:
        # A patch made only by the class's setUp cannot reach a process the test's OWN body spawns (review P8-10 round 1, MED-6:
        # `tests/test_after.py` reassigns `paths.flow_path` in `setUpClass` and one test runs `iris shoot --after` in a child).
        patched = False
    internal = patched or bool({"PRIV", "FAKE"} & method)
    peeks = bool({"PRIV", "FAKE", "RAWBROWSER", "PRIVATTR"} & method)
    if row["module"] in META_MODULES:
        return "meta"
    if "SRC" in method:
        return "source"
    if spawn and not patched:
        return "a-peeks" if peeks else "a"
    if inproc and not internal:
        return "a2-peeks" if ({"RAWBROWSER", "PRIVATTR"} & method) else "a2"
    return "other"


def derive():
    rows = enumerate_tests()
    counts = collections.Counter()
    out = []
    for r in rows:
        method, sig = signals_of(r)
        k = classify(r, method, sig)
        counts[k] += 1
        if k in BOUNDARY:
            face = []
            if {"INPROC_CLI"} & method or ("SPAWN" in sig and "INPROC_MCP" not in method):
                face.append("cli")
            if {"INPROC_MCP"} & method:
                face.append("mcp")
            out.append({"id": r["id"], "module": r["module"], "cls": r["cls"], "method": r["method"], "def": r["def"], "class": k,
                        "browser_hint": bool("BROWSER_REF" in sig or "BASE:BROWSER" in sig),
                        "signals": sorted(method & {"SPAWN", "SPAWNCONST", "INPROC_CLI", "INPROC_MCP", "PATCH_ENV", "PATCH_STDLIB",
                                                    "PRIVATTR", "RAWBROWSER", "PRIV", "FAKE"}),
                        "face_hint": face or ["cli"]})
    return len(rows), counts, out


def render(total, counts, tests):
    return {"format": 1, "rule": "conformance/tools/boundary_tests.py (docstring)", "enumerated": total,
            "classes": {k: counts[k] for k in sorted(counts)}, "boundary": len(tests), "tests": tests}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    total, counts, tests = derive()
    doc = render(total, counts, tests)
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--loader-check" in argv:
        return loader_check([r for r in enumerate_tests()])
    if "--write" in argv:
        os.makedirs(os.path.dirname(LIST_PATH), exist_ok=True)
        with open(LIST_PATH, "w", encoding="utf-8") as fh:
            fh.write(text)
    if "--check" in argv:
        have = open(LIST_PATH, encoding="utf-8").read() if os.path.exists(LIST_PATH) else ""
        if have != text:
            print("conformance/boundary/tests.json differs from what the rule derives from the source")
            return 1
    print("enumerated %d tests; %s; boundary %d" % (total, ", ".join("%s %d" % (k, counts[k]) for k in sorted(counts)), len(tests)))
    return 0


def loader_check(rows):
    import unittest
    sys.path.insert(0, ROOT)
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    suite = unittest.TestLoader().discover(os.path.join(ROOT, "tests"), top_level_dir=ROOT)
    ids = []

    def walk(s):
        for t in s:
            if isinstance(t, unittest.TestSuite):
                yield from walk(t)
            else:
                yield t
    for t in walk(suite):
        ids.append(t.id())
    mine = collections.Counter(r["id"] for r in rows)
    theirs = collections.Counter(ids)
    only_mine = sorted((mine - theirs).elements())
    only_theirs = sorted((theirs - mine).elements())
    print("static %d, loader %d, only static %d, only loader %d" % (sum(mine.values()), len(ids), len(only_mine), len(only_theirs)))
    known = [x for x in only_theirs if x.startswith(DYNAMIC_PREFIXES)]
    if len(known) == len(only_theirs) and not only_mine:
        print("every loader-only id is built at import time by a factory in tests.test_worlds (setattr) or tests.test_clipping "
              "(a function-local class): %d probe-level tests, none boundary" % len(known))
        return 0
    for x in only_mine[:20]:
        print("  only static:", x)
    for x in only_theirs[:20]:
        print("  only loader:", x)
    return 0 if not only_mine and not only_theirs else 1


if __name__ == "__main__":
    sys.exit(main())
