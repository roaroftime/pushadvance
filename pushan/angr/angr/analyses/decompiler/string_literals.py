"""
Recognise string constants without a CFG.

The code generator prints a pointer argument as a string literal when the CFG has classified the
bytes it points to (``cfg.memory_data``).  A devirtualised function is decompiled without such a
CFG -- there is no recovered program around it, only the function -- so every string came out as
the address of an anonymous global::

    printf(&g_7ff73d609310);  scanf(&g_7ff73d609324, &v4);  LoadLibraryA(&g_14000e320);

:func:`string_at` looks at the loaded image instead.  It accepts NUL-terminated printable ASCII and
UTF-16LE (the ``W`` half of the Windows API) and is deliberately hard to please, because a wrong
literal is worse than an address:

* the bytes must be initialised data of the image that the program cannot write (a section that is
  not writable; a raw memory dump has no sections, and is accepted).  A string in writable data --
  ``char fmt[] = "%d";`` at file scope, or a compiler that does not pool literals in ``.rdata`` -- is
  not printed as a literal, because nothing says it still holds that text when the code runs; the
  declaration of the global gets a comment with its initial content instead
  (``extern char g_14009c008;  // "Correct"``);
* when the callee's prototype does not say ``char *``, at least four characters -- in a 32-bit image
  based at 0x400000 every pointer stored in a table is three printable bytes and a NUL;
* nothing but printable characters, tab, CR and LF up to the terminator.
"""
from typing import Optional

from ...knowledge_plugins.cfg.memory_data import MemoryData, MemoryDataSort

MAX_CHARS = 2048
MIN_CHARS_UNTYPED = 4
_PRINTABLE = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def _read(project, addr: int, size: int) -> bytes:
    """Up to `size` bytes of the image at `addr` (fewer at the end of what is mapped)."""
    out = b""
    step = 256
    while len(out) < size:
        want = min(step, size - len(out))
        try:
            chunk = bytes(project.loader.memory.load(addr + len(out), want))
        except Exception:  # pylint:disable=broad-except
            if want == 1:
                break
            step = max(1, want // 2)  # near the end of the mapping: creep up to it
            continue
        if not chunk:
            break
        out += chunk
    return out


def _constant_data(project, addr: int, allow_writable: bool = False) -> bool:
    loader = project.loader
    try:
        if loader.find_object_containing(addr) is None:
            return False
        section = loader.find_section_containing(addr)
        if section is not None:
            return allow_writable or not section.is_writable
        obj = loader.find_object_containing(addr)
        if getattr(obj, "sections", None):
            return False  # the object has sections and this address is in none of them
        return True  # a raw dump: all there is to go by is the content
    except Exception:  # pylint:disable=broad-except
        return False


def string_at(project, addr: int, typed: bool = False, allow_writable: bool = False) -> Optional[MemoryData]:
    """
    :param typed:          The value is known to be a ``char *`` (or ``wchar_t *``), so a short string is
                           believable.
    :param allow_writable: Accept data the program can write as well.  What is found there is the string the
                           image starts out with, not necessarily what is there when the code runs -- good for
                           a comment, not for a literal.
    :return:               A MemoryData of sort String or UnicodeString with its content set, or None.
    """
    if not isinstance(addr, int) or addr < 0x1000 or project is None:
        return None
    if not _constant_data(project, addr, allow_writable):
        return None
    min_chars = 1 if typed else MIN_CHARS_UNTYPED
    data = _read(project, addr, MAX_CHARS + 2)
    if len(data) < 2:
        return None

    end = data.find(b"\x00")

    # UTF-16LE: printable characters, each followed by a zero byte.  (looked at first: its first character is
    # also a one-character ASCII string)
    if end == 1 and data[0] in _PRINTABLE:
        n = 0
        while 2 * n + 1 < len(data) and data[2 * n] in _PRINTABLE and data[2 * n + 1] == 0:
            n += 1
        terminated = 2 * n + 1 < len(data) and data[2 * n] == 0 and data[2 * n + 1] == 0
        if terminated and 2 <= n <= MAX_CHARS and n >= min_chars:
            md = MemoryData(addr, 2 * n + 2, MemoryDataSort.UnicodeString)
            md.content = data[:2 * n]
            return md

    # ASCII
    if min_chars <= end <= MAX_CHARS and all(b in _PRINTABLE for b in data[:end]):
        if not data[:end].strip(b" \t\r\n") and not typed:
            return None  # only whitespace
        md = MemoryData(addr, end + 1, MemoryDataSort.String)
        md.content = data[:end]
        return md
    return None
