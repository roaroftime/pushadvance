"""Run a sample's script.py and record how the VEX of an instruction window changes from pass to pass.

A decompile-only replay cannot show a mistake of the front end: the dump it starts from already has it.  This
runs the whole pipeline (cwd = the sample directory) and, after every method of VMDeobfuscation that returns a
graph, collects one "window" of VEX from every node that has it:

    watch_passes.py <out-file> <start-addrs> <end-addrs>          (addresses in hex, comma separated)

A window is the statements from the first IMark whose address is one of the start addresses up to the
statements of the IMark at one of the end addresses (a start address that is also an end address is a window of
one instruction).  Temporaries are renamed in order of appearance, so the same code in different nodes is the
same text.  Whenever the collection differs from the one before, the name of the pass is written with the
windows that went, came, or changed in number.  Reading the file top to bottom names the pass that deleted or
rewrote the instruction: this is how the store that fills a VM context slot was traced to the whole-CFG dead
assignment removal (66 copies, 2 at the end).  Through tools/dev.sh:

    tools/dev.sh watch newstar_backdoor_themida watch.txt eee92e eee92e
"""
import collections
import re
import runpy
import sys

import pyvex

OUT_PATH = sys.argv[1]
STARTS = {int(a, 16) for a in sys.argv[2].split(",")}
ENDS = {int(a, 16) for a in sys.argv[3].split(",")}
sys.argv = ["script.py"]
OUT = open(OUT_PATH, "w")

_TMP = re.compile(r"\bt(\d+)\b")
_cache = {}          # id(irsb) -> (irsb, tuple of window texts)
_last = collections.Counter()
_calls = collections.Counter()


def _stmt_text(stmt, irsb):
    try:
        return stmt.__str__(arch=irsb.arch, tyenv=irsb.tyenv)
    except Exception:  # pylint:disable=broad-except
        return str(stmt)


def _windows(irsb):
    found = []
    cur = None
    closing = False
    for stmt in irsb.statements:
        if isinstance(stmt, pyvex.stmt.IMark):
            if cur is not None and closing:
                found.append(cur)
                cur = None
                closing = False
            if cur is None and stmt.addr in STARTS:
                cur = []
            if cur is not None and stmt.addr in ENDS:
                closing = True
        if cur is not None:
            cur.append(_stmt_text(stmt, irsb))
    if cur is not None:
        found.append(cur)
    out = []
    for lines in found:
        names = {}

        def rename(m):
            return names.setdefault(m.group(1), "T%d" % len(names))

        out.append("\n".join(_TMP.sub(rename, line) for line in lines))
    return tuple(out)


def watch(cfg, name):
    global _last
    _calls[name] += 1
    now = collections.Counter()
    alive = {}
    try:
        nodes = list(cfg.nodes())
    except Exception:  # pylint:disable=broad-except
        return
    count = len(nodes)
    for node in nodes:
        irsb = getattr(node, "irsb", None)
        if irsb is None or getattr(node, "is_simprocedure", False):
            continue
        for text in _windows(irsb):
            now[text] += 1
    del nodes
    if now != _last:
        OUT.write("=" * 100 + "\n")
        OUT.write("after %s (call %d): %d nodes, %d windows, %d distinct\n"
                  % (name, _calls[name], count, sum(now.values()), len(now)))
        for text in sorted(set(_last) - set(now)):
            OUT.write("--- gone (was %d)\n%s\n" % (_last[text], text))
        for text in sorted(set(now) - set(_last)):
            OUT.write("+++ new (%d)\n%s\n" % (now[text], text))
        for text in sorted(set(now) & set(_last)):
            if now[text] != _last[text]:
                OUT.write("... count %d -> %d of a window starting: %s\n"
                          % (_last[text], now[text], text.split("\n", 2)[1][:80] if "\n" in text else text[:80]))
        OUT.flush()
        _last = now


def _wrap(name, fn):
    def wrapped(self, *args, **kwargs):
        result = fn(self, *args, **kwargs)
        if result is not None and callable(getattr(result, "nodes", None)):
            watch(result, name)
        return result
    wrapped.__name__ = getattr(fn, "__name__", name)
    return wrapped


import angr  # noqa: E402  pylint:disable=wrong-import-position
from angr.analyses.vm_deobfuscation import vm_deobfuscation as vmd  # noqa: E402  pylint:disable=wrong-import-position

for _name, _fn in list(vars(vmd.VMDeobfuscation).items()):
    if callable(_fn) and not _name.startswith("__") and not isinstance(_fn, (staticmethod, classmethod, type)):
        setattr(vmd.VMDeobfuscation, _name, _wrap(_name, _fn))

try:
    runpy.run_path("script.py", run_name="__main__")
finally:
    OUT.write("END\n")
    OUT.close()
