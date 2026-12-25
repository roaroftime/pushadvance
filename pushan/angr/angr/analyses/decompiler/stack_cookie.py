"""
Remove the calls to the stack cookie check that MSVC puts in front of every ``ret``.

A function compiled with ``/GS`` stores ``__security_cookie ^ <frame address>`` in its frame on
entry and, before it returns, passes the stored value (xor-ed back) to ``__security_check_cookie``,
which returns normally if it is intact and preserves every register -- the return value of the
function is already in ``eax`` when the check is called.

The decompiler has a pass that removes both halves (``WinStackCanarySimplifier``), but it looks for
the load of ``__security_cookie`` in the first block and for a fixed sequence of statements in front
of the call.  In a devirtualised function the first half was executed by the VM: the cookie is a
constant by now and the store is somewhere among the VM's own.  The pass finds nothing, and the
check stays in the output as a call that appears to *produce* the return value::

    v10 = 3141592654 ^ &v6;
    ...
    v15 = security_check_cookie(3141592654);
    return v15;

where the source says ``return 0;``.

The call itself is never virtualised -- it is a call to a library function with a known name -- so
this pass simply deletes it.  The value ``eax`` had before the call then reaches the ``return`` by the
ordinary route, and the store of the cookie, which nothing reads any more, is removed as dead like any
other.

It has to happen before the first simplification of the function, not only once call sites are made: a
call statement fresh from the lifter says it returns in ``eax``, the ``xor eax, eax`` in front of the check
is dead by that, and the first round of dead assignment removal takes it.  Deleting the call afterwards
leaves the ``return`` with whatever was in ``eax`` before the ``xor`` (samples/newstar_infect_themida: the
scratch value of the last VM handler).  At that early point the callee is known by its address only, so a
check the sample has hooked is recognised by the name the hook is displayed under.
"""
import logging

from ailment.expression import Const
from ailment.statement import Assignment, Call

_l = logging.getLogger(name=__name__)

COOKIE_CHECK_NAMES = frozenset({"security_check_cookie"})


def _plain_name(name) -> str:
    """A symbol name without the decoration of the C calling conventions (``@__security_check_cookie@4``)."""
    if not isinstance(name, str):
        return ""
    name = name.lstrip("@_")
    at = name.find("@")
    if at > 0:
        name = name[:at]
    return name


def _is_cookie_check(call, functions, project=None) -> bool:
    if not isinstance(call, Call):
        return False
    target = call.target
    if isinstance(target, str):
        return _plain_name(target) in COOKIE_CHECK_NAMES
    if not (isinstance(target, Const) and isinstance(target.value, int)):
        return False
    if project is not None:
        try:
            hook = project.hooked_by(target.value) if project.is_hooked(target.value) else None
        except Exception:  # pylint:disable=broad-except
            hook = None
        if hook is not None and _plain_name(getattr(hook, "display_name", None)) in COOKIE_CHECK_NAMES:
            return True
    try:
        func = functions.function(addr=target.value) if functions is not None else None
    except Exception:  # pylint:disable=broad-except
        func = None
    if func is None:
        return False
    return _plain_name(getattr(func, "name", None)) in COOKIE_CHECK_NAMES


def remove_cookie_checks(graph, functions, project=None) -> int:
    """
    Delete every statement of the AIL graph that calls the stack cookie check (in place: statement lists are
    replaced, statements are not mutated).

    :param functions: The function manager (``kb.functions``), to give call targets their names.
    :param project:   The project, to recognise a check that is hooked under its name.
    :return:          The number of calls removed.
    """
    removed = 0
    for block in list(graph.nodes()):
        statements = getattr(block, "statements", None)
        if not statements:
            continue
        kept = []
        for stmt in statements:
            call = stmt
            if isinstance(stmt, Assignment) and isinstance(stmt.src, Call):
                call = stmt.src  # ``eax = check(...)``: the check leaves eax as it was
            if _is_cookie_check(call, functions, project):
                removed += 1
                continue
            kept.append(stmt)
        if len(kept) != len(statements):
            block.statements = kept
    if removed:
        _l.debug("Removed %d calls to the stack cookie check.", removed)
    return removed
