#!/usr/bin/env bash
# Run things in the pushan-artifact image with this checkout's edited sources
# bind-mounted over the angr installed in the image, so a change to a pass takes
# effect without rebuilding the image.
#
#   tools/dev.sh test                      binary-free unit tests of the fork's passes
#   tools/dev.sh replay <sample> [out.c]   decompile-only replay (about a minute; needs
#                                          samples/<sample>/decompiled_dump.json.gz from an earlier run)
#   tools/dev.sh run <sample>              full pipeline run of samples/<sample>/script.py
#   tools/dev.sh watch <sample> <out> <start-addrs> <end-addrs>
#                                          full run that records one instruction window after every
#                                          front-end pass (tools/watch_passes.py)
#   tools/dev.sh py <file.py> [args...]    run a python file (path relative to the repo)
#
# Environment: PUSHAN_IMAGE (default pushan-artifact:latest),
#              PUSHAN_DEV_DIRS (space-separated dirs/files under pushan/angr/angr to mount).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${PUSHAN_IMAGE:-pushan-artifact:latest}"
SRC="$REPO/pushan/angr/angr"
DST=/opt/pushan/lib/python3.12/site-packages/angr
DIRS="${PUSHAN_DEV_DIRS:-knowledge_plugins/functions/function.py analyses/decompiler/peephole_optimizations analyses/propagator analyses/decompiler/decompiler.py analyses/decompiler/block_simplifier.py analyses/decompiler/clinic.py analyses/decompiler/block_entry_sp.py analyses/decompiler/stack_temp_forwarding.py analyses/decompiler/jump_targets.py analyses/decompiler/rep_string_loops.py analyses/decompiler/string_literals.py analyses/decompiler/return_duplication.py analyses/decompiler/stack_cookie.py analyses/decompiler/static_slot_promotion.py analyses/typehoon/simple_solver.py analyses/decompiler/structured_codegen/c.py analyses/decompiler/callsite_maker.py procedures/definitions/msvcr.py analyses/decompiler/ail_simplifier.py analyses/symbolizer/symbolizer.py analyses/vm_deobfuscation/vm_deobfuscation.py analyses/vm_deobfuscation/deobf_writer.py analyses/cfg/cfg_vm_deobfuscation.py analyses/reaching_definitions/engine_vex.py analyses/reaching_definitions/function_handler.py}"
PY=/opt/pushan/bin/python

MOUNTS=(-v "$REPO:/work")
for d in $DIRS; do
  MOUNTS+=(-v "$SRC/$d:$DST/$d:ro")
done
# the vendored claripy and ailment files that differ from the packages installed in the image
CLARIPY_SRC="$REPO/pushan/claripy/claripy"
CLARIPY_DST=/opt/pushan/lib/python3.12/site-packages/claripy
for d in ${PUSHAN_DEV_CLARIPY:-frontend_mixins/model_cache_mixin.py}; do
  MOUNTS+=(-v "$CLARIPY_SRC/$d:$CLARIPY_DST/$d:ro")
done
AILMENT_SRC="$REPO/pushan/ailment/ailment"
AILMENT_DST=/opt/pushan/lib/python3.12/site-packages/ailment
for d in ${PUSHAN_DEV_AILMENT:-statement.py}; do
  MOUNTS+=(-v "$AILMENT_SRC/$d:$AILMENT_DST/$d:ro")
done

TESTS="test_flag_condition_recovery test_masked_select_to_ite test_ite_hoist test_eager_eval_const
       test_block_eval test_symbolizer_snapshots test_rda_vex_registers test_rda_cookie_check test_dead_definition_cycles test_stale_based_loads test_graph_order test_block_entry_sp test_stack_temp_forwarding
       test_static_store_load_forwarding test_bitwise_canonicalization
       test_equality_with_offset test_propagator_logical_or test_call_defines_pointed_variable
       test_divmod_of_zero_extended test_escaped_stack_offsets test_jump_targets test_rep_string_loops test_string_literals test_cascading_conversions test_deterministic_output test_variadic_argument_types test_return_duplication test_stack_cookie test_static_slot_promotion test_indexed_static_loads test_deobf_dump_prototypes
       test_claripy_shared_weak_sets test_function_block_cache"

cmd="${1:-}"
[ $# -gt 0 ] && shift
case "$cmd" in
  test)
    rc=0
    for t in $TESTS; do
      echo "##### $t"
      docker run --rm "${MOUNTS[@]}" "$IMAGE" "$PY" "/work/pushan/angr/tests/$t.py" 2>&1 \
        | grep -v "pkg_resources" | grep -v "^PASS" || true
      [ "${PIPESTATUS[0]}" -eq 0 ] || rc=1
    done
    exit $rc
    ;;
  replay)
    sample="${1:?usage: dev.sh replay <sample> [out.c]}"
    if [ $# -ge 2 ]; then
      docker run --rm "${MOUNTS[@]}" -w /work "$IMAGE" "$PY" /work/tools/replay_decompile.py "/work/samples/$sample" -o "/work/$2"
    else
      docker run --rm "${MOUNTS[@]}" -w /work "$IMAGE" "$PY" /work/tools/replay_decompile.py "/work/samples/$sample"
    fi
    ;;
  run)
    sample="${1:?usage: dev.sh run <sample>}"
    docker run --rm "${MOUNTS[@]}" -w "/work/samples/$sample" "$IMAGE" \
      bash -c "source /opt/pushan/bin/activate && python script.py"
    ;;
  watch)
    sample="${1:?usage: dev.sh watch <sample> <out-file> <start-addrs> <end-addrs>}"
    out="${2:?usage: dev.sh watch <sample> <out-file> <start-addrs> <end-addrs>}"
    docker run --rm "${MOUNTS[@]}" -w "/work/samples/$sample" "$IMAGE"       bash -c "source /opt/pushan/bin/activate && python /work/tools/watch_passes.py '/work/$out' '$3' '$4'"
    ;;
  py)
    file="${1:?usage: dev.sh py <file.py> [args...]}"
    shift
    docker run --rm "${MOUNTS[@]}" -w /work "$IMAGE" "$PY" "/work/$file" "$@"
    ;;
  *)
    sed -n '2,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
