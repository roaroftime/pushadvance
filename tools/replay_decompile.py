#!/usr/bin/env python3
"""Decompile-only replay of a sample.

A full run of a sample spends almost all of its time (ten minutes to hours)
recovering the control-flow graph; the decompiler -- where the condition
recovery passes live -- is the short tail.  Every run writes the decompiler's
input to ``decompiled_dump.json.gz`` in the sample directory.  This script
reloads that dump and runs only the decompiler, which takes about a minute, so
a change to a decompiler pass can be tried on real samples quickly.

    replay_decompile.py <sample-dir> [-o out.c] [--pickle graph.pickle] [--binary NAME]

The binary and its ``main_opts`` (e.g. a base address) are taken from the
``angr.Project("./...")`` line of the sample's ``script.py`` unless ``--binary``
is given.  Of the script's hooks only the one of the stack cookie check is
installed (the decompiler removes calls to it, and knows it by the name the
hook is displayed under), so the prototype of a hooked library call can differ
from a full run (the Themida samples show ``scanf`` with one argument instead
of two); the recovered structure and conditions are the same.  Run it with the image's pushan interpreter (see tools/dev.sh, which
also mounts the edited sources).
"""
import argparse
import ast
import logging
import os
import pickle
import re
import sys
import time


def _literal_with_names(expr: str, script_text: str):
    """
    Evaluate a literal that may mention names the script defines as plain numbers at top level
    (``main_opts={'base_addr': IMAGE_BASE}`` with ``IMAGE_BASE = 0x400000`` further up).  {} if it cannot be done.
    """
    names = {}
    for nm, value in re.findall(r"^([A-Za-z_]\w*)\s*=\s*(0[xX][0-9a-fA-F_]+|\d[\d_]*)\s*(?:#.*)?$", script_text, re.MULTILINE):
        names[nm] = int(value.replace("_", ""), 0)

    def ev(node):
        if isinstance(node, ast.Dict):
            return {ev(k): ev(v) for k, v in zip(node.keys, node.values)}
        if isinstance(node, (ast.List, ast.Tuple)):
            return [ev(e) for e in node.elts]
        if isinstance(node, ast.Name) and node.id in names:
            return names[node.id]
        return ast.literal_eval(node)  # numbers, strings, True/False/None; ValueError for anything else

    try:
        return ev(ast.parse(expr.strip(), mode="eval").body)
    except (ValueError, SyntaxError):
        return {}


def _project_args_from_script(sample_dir: str):
    """What the sample's script.py passes to its first angr.Project("./...") call and which default
    calling convention it sets: (binary name, main_opts, calling convention name or None)."""
    with open(os.path.join(sample_dir, "script.py"), "r", encoding="utf-8") as fp:
        text = fp.read()
    m = re.search(r'angr\.Project\(\s*"\./([^"]+)"', text)
    if m is None:
        raise SystemExit('cannot find angr.Project("./...") in script.py; pass --binary')
    # the rest of the call, which may span several lines: up to its closing parenthesis
    depth, end = 1, m.end()
    while end < len(text) and depth:
        depth += {"(": 1, ")": -1}.get(text[end], 0)
        end += 1
    main_opts = {}
    mo = re.search(r"main_opts\s*=\s*(\{[^}]*\})", text[m.end():end])
    if mo is not None:
        main_opts = _literal_with_names(mo.group(1), text)
    cc = re.search(r"^proj\.factory\._default_cc\s*=\s*angr\.calling_conventions\.(\w+)", text, re.MULTILINE)
    return m.group(1), main_opts, cc.group(1) if cc else None


def _cookie_check_hooks(sample_dir: str):
    """The addresses the sample's script.py hooks as the stack cookie check (uncommented
    ``proj.hook(0x..., ...`` whose stub is displayed as ``security_check_cookie``)."""
    with open(os.path.join(sample_dir, "script.py"), "r", encoding="utf-8") as fp:
        text = fp.read()
    found = re.findall(r'^proj\.hook\(\s*(0x[0-9a-fA-F]+|[A-Za-z_]\w*)\s*,[^\n]*\n?[^\n#]*'
                       r'display_name="_*security_check_cookie"', text, re.MULTILINE)
    addrs = []
    for addr in found:
        if not addr.startswith("0x"):
            # a name the script gave the address
            m = re.search(r"^%s\s*=\s*(0x[0-9a-fA-F]+)" % re.escape(addr), text, re.MULTILINE)
            if m is None:
                continue
            addr = m.group(1)
        addrs.append(int(addr, 16))
    return addrs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sample_dir")
    ap.add_argument("-o", "--output", help="write the pseudocode here instead of stdout")
    ap.add_argument("--pickle", help="also pickle the final AIL graph (clinic.cc_graph) here")
    ap.add_argument("--binary", help="binary file name inside the sample directory")
    ap.add_argument("-v", "--verbose", action="store_true", help="keep angr's logging enabled")
    args = ap.parse_args()

    if not args.verbose:
        logging.disable(logging.CRITICAL)

    import angr  # pylint:disable=import-outside-toplevel
    from angr.analyses.vm_deobfuscation.deobf_reader import load_decompilation_input  # pylint:disable=import-outside-toplevel

    sample_dir = os.path.abspath(args.sample_dir)
    dump = os.path.join(sample_dir, "decompiled_dump.json.gz")
    if not os.path.exists(dump):
        raise SystemExit(f"{dump} not found: run the sample's script.py once to produce it")
    binary, main_opts, cc_name = _project_args_from_script(sample_dir)
    if args.binary:
        binary = args.binary

    os.chdir(sample_dir)  # the samples refer to their files relatively
    proj = angr.Project(os.path.join(sample_dir, binary), auto_load_libs=False, main_opts=main_opts)
    cc = getattr(angr.calling_conventions, cc_name, None) if cc_name else None
    if cc is not None:
        proj.factory._default_cc = cc  # as the sample script does

    for addr in _cookie_check_hooks(sample_dir):
        proj.hook(addr, angr.SIM_PROCEDURES["stubs"]["Nop"](project=proj, prototype="void x(int a)",
                                                            display_name="security_check_cookie"), replace=True)

    t0 = time.time()
    func, kwargs = load_decompilation_input(proj, dump)
    t1 = time.time()
    dec = proj.analyses.Decompiler(func, **kwargs)
    t2 = time.time()
    sys.stderr.write(f"load {t1 - t0:.1f}s, decompile {t2 - t1:.1f}s\n")

    text = dec.codegen.text
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fp:
            fp.write(text)
    else:
        sys.stdout.write(text)
    if args.pickle:
        with open(args.pickle, "wb") as fp:
            pickle.dump(dec.clinic.cc_graph, fp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
