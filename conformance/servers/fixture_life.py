"""A fixture server exits when the process that started it is gone (P8-08).

A fixture used to live inside the test process and died with it. As a process of its own it would outlive a
test runner that was SIGKILLed (a by-hand run stopped from outside, a gate worker killed): a listener left on
a port, a temp directory left behind. Every fixture script calls `exit_with_parent()` first thing in `main()`.

It records the parent's pid at start and polls `os.getppid()` from a daemon thread: when the parent dies the
kernel reparents the child, the number changes, and the server sends itself SIGTERM (so the dump mode's
handler still writes the record in flight). Nothing here looks at a process by name or signals any pid but
its own, and it works however the parent started the child (a `Popen` from any thread, with or without a
helper), which a parent-death signal tied to the spawning THREAD would not.

`cleanup` is the list of files the PARENT's helper put in temp directories for this server (the portfile, the
spec or params file, the request log). A parent that was killed never removes them, so the server does, on the
way out: it unlinks exactly those files and then `os.rmdir`s each directory they were in, which only succeeds
on an EMPTY directory. Nothing else is deleted and nothing is removed recursively. The list may grow after the
call (a script learns its log path when it has read its spec).
"""
import os
import signal
import threading
import time


def _tidy(cleanup):
    dirs = []
    for path in list(cleanup):
        if not path:
            continue
        try:
            os.unlink(path)
        except OSError:
            pass
        d = os.path.dirname(os.path.abspath(path))
        if d not in dirs:
            dirs.append(d)
    for d in dirs:
        try:
            os.rmdir(d)
        except OSError:
            pass


def exit_with_parent(cleanup=(), poll=0.25, grace=5.0):
    parent = os.getppid()

    def watch():
        while os.getppid() == parent:
            time.sleep(poll)
        _tidy(cleanup)
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(grace)
        os._exit(143)  # SIGTERM was held up (a record being written): the grace is over

    threading.Thread(target=watch, daemon=True, name="fixture-parent-watch").start()
