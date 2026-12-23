"""String constants are recognised from the bytes of the image when there is no CFG to ask."""
from angr.analyses.decompiler.string_literals import string_at, MAX_CHARS
from angr.knowledge_plugins.cfg.memory_data import MemoryDataSort


class _Section:
    def __init__(self, lo, hi, writable):
        self.lo, self.hi, self.is_writable = lo, hi, writable


class _Object:
    def __init__(self, sections):
        self.sections = sections


class _Loader:
    def __init__(self, base, data, sections=(), has_sections=True):
        self.base, self.data = base, data
        self._sections = list(sections)
        self._obj = _Object(self._sections if has_sections else [])
        self.memory = self

    def find_object_containing(self, addr):
        return self._obj if self.base <= addr < self.base + len(self.data) else None

    def find_section_containing(self, addr):
        for s in self._sections:
            if s.lo <= addr < s.hi:
                return s
        return None

    def load(self, addr, size):
        off = addr - self.base
        if off < 0 or off + size > len(self.data):
            raise KeyError(addr)
        return self.data[off:off + size]


class _Project:
    def __init__(self, loader):
        self.loader = loader


BASE = 0x140000000


def project(data, writable=False, has_sections=True, section=True):
    sections = [_Section(BASE, BASE + len(data), writable)] if (has_sections and section) else []
    return _Project(_Loader(BASE, data, sections, has_sections))


def test_ascii():
    p = project(b"Enter a number: \x00%llu\x00\n\x00rest")
    md = string_at(p, BASE)
    assert md.sort == MemoryDataSort.String and md.content == b"Enter a number: " and md.size == 17
    assert md.addr == BASE
    assert string_at(p, BASE + 17).content == b"%llu"
    # a short string is only believed when the prototype says it is one
    assert string_at(p, BASE + 22) is None
    assert string_at(p, BASE + 22, typed=True).content == b"\n"
    # pointing into the middle of a string is still a string
    assert string_at(p, BASE + 6).content == b"a number: "


def test_utf16():
    text = r"C:\Windows\*.exe".encode("utf_16_le")
    p = project(text + b"\x00\x00" + b"x\x00\x00\x00")
    md = string_at(p, BASE)
    assert md.sort == MemoryDataSort.UnicodeString and md.content == text and md.size == len(text) + 2
    assert md.content.decode("utf_16_le") == r"C:\Windows\*.exe"
    assert string_at(p, BASE + len(text) + 2) is None                # one character
    # with a prototype that says char*, one character and a NUL is a string -- an ASCII one
    one = string_at(p, BASE + len(text) + 2, typed=True)
    assert one.sort == MemoryDataSort.String and one.content == b"x"
    # but two or more characters spaced out with zero bytes are wide whatever the prototype says
    assert string_at(p, BASE, typed=True).sort == MemoryDataSort.UnicodeString


def test_things_that_are_not_strings():
    assert string_at(project(b"\x24\x34\x40\x00" * 4), BASE) is None            # a table of 32-bit pointers
    assert string_at(project(b"\x48\x8b\x05\x00abcd\x00"), BASE) is None        # code
    assert string_at(project(b"abc\xffdef\x00"), BASE) is None                  # not printable
    assert string_at(project(b"abcdefgh"), BASE) is None                        # never terminated
    assert string_at(project(b"    \x00"), BASE) is None                        # only blanks
    assert string_at(project(b"\x00abcd\x00"), BASE) is None                    # empty
    assert string_at(project(b"\x00abcd\x00"), BASE, typed=True) is None
    assert string_at(project(b"a" * (MAX_CHARS + 10) + b"\x00"), BASE) is None  # too long to be one
    assert string_at(project(b"abcd\x00"), 0x10) is None
    assert string_at(project(b"abcd\x00"), BASE + 0x1000) is None               # not mapped
    assert string_at(None, BASE) is None
    assert string_at(project(b"abcd\x00"), None) is None


def test_only_data_the_program_cannot_change():
    assert string_at(project(b"NOTEPAD.EXE\x00", writable=True), BASE) is None
    assert string_at(project(b"NOTEPAD.EXE\x00", writable=True), BASE, typed=True) is None
    assert string_at(project(b"NOTEPAD.EXE\x00"), BASE).content == b"NOTEPAD.EXE"
    # an object with sections, and the address in none of them
    assert string_at(project(b"NOTEPAD.EXE\x00", section=False), BASE) is not None  # no section list at all
    p = _Project(_Loader(BASE, b"NOTEPAD.EXE\x00", [_Section(BASE + 0x100, BASE + 0x200, False)]))
    assert string_at(p, BASE) is None
    # a raw memory dump has no sections; the content is all there is to go by
    assert string_at(project(b"Correct!\n\x00", has_sections=False), BASE).content == b"Correct!\n"


def test_writable_data_on_request():
    """For a comment on the declaration of a global: what the image starts out with."""
    p = project(b"Correct" + bytes(1) + b"Wrong" + bytes(1), writable=True)
    assert string_at(p, BASE, typed=True) is None
    assert string_at(p, BASE, typed=True, allow_writable=True).content == b"Correct"
    assert string_at(p, BASE + 8, typed=True, allow_writable=True).content == b"Wrong"
    assert string_at(project(bytes(8), writable=True), BASE, typed=True, allow_writable=True) is None


def test_string_at_the_very_end_of_the_image():
    p = project(b"\x01\x02tail\x00")
    assert string_at(p, BASE + 2).content == b"tail"
    assert string_at(project(b"\x01\x02tail"), BASE + 2) is None


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS " + fn.__name__)
        except AssertionError as e:
            failed += 1
            print("FAIL " + fn.__name__ + "  " + str(e)[:1500])
    print(f"\n{len(fns) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
