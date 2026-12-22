#!/usr/bin/env python3
"""Decompile-only replay of a sample.

A full run of a sample spends almost all of its time (ten minutes to hours)
recovering the control-flow graph; the decompiler -- where the condition
recovery passes live -- is the short tail.  Every run writes the decompiler's
input to ``decompiled_dump.json.gz`` in the sample directory.  This script
reloads that dump and runs only the decompiler, which takes about a minute, so
a change to a decompiler pass can be tried on real samples quickly.

    replay_decompile.py <sample-dir> [-o out.c] [--pickle graph.pickle] [--binary NAME]

The binary is taken from the ``angr.Project("./...")`` line of the sample's
``script.py`` unless ``--binary`` is given.  Run it with the image's pushan
interpreter (see tools/dev.sh, which also mounts the edited sources).
"""
import argparse
import logging
import os
import pickle
import re
import sys
import time


def _binary_from_script(sample_dir: str) -> str:
    with open(os.path.join(sample_dir, "script.py"), "r", encoding="utf-8") as fp:
        m = re.search(r'angr\.Project\(\s*"\./([^"]+)"', fp.read())
    if m is None:
        raise SystemExit("cannot find angr.Project(\"./...\") in script.py; pass --binary")
    return m.group(1)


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
    binary = args.binary or _binary_from_script(sample_dir)

    os.chdir(sample_dir)  # the samples refer to their files relatively
    proj = angr.Project(os.path.join(sample_dir, binary), auto_load_libs=False)
    proj.factory._default_cc = angr.calling_conventions.SimCCMicrosoftAMD64  # as the sample scripts do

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
