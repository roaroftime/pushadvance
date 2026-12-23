# Microsoft Visual C/C++ Runtime
from . import SimLibrary
from .. import SIM_PROCEDURES as P
from ...calling_conventions import SimCCMicrosoftAMD64

libc = SimLibrary()
libc.set_library_names('msvcrt.dll', 'msvcr71.dll', 'msvcr100.dll', 'msvcr110.dll', 'msvcrt20.dll', 'msvcrt40.dll',
                       'msvcr120.dll')
libc.add_all_from_dict(P['libc'])
libc.add_all_from_dict(P['msvcr']) # overwrite any that are also defined in libc
libc.set_non_returning('_exit', 'abort', 'exit', '_invoke_watson')

libc.add_alias('_initterm', '_initterm_e')

libc.set_default_cc('AMD64', SimCCMicrosoftAMD64)

for name, procedure in libc.procedures.items():
    if procedure.prototype is not None:
        libc.set_prototype(name, procedure.prototype)

# The prototypes above are the stubs' own, which know the fixed arguments only: printf, scanf, sprintf and the
# other format functions come out as "(char*) -> char*". A call site built from such a prototype has no
# formatted arguments, and the code that computed them is then removed as dead. The C library's declarations
# are the same on every platform as far as the variadic part goes, so take those.
from .glibc import libc as _glibc  # pylint:disable=wrong-import-position

for name, proto in _glibc.prototypes.items():
    if proto is not None and proto.variadic and name in libc.procedures:
        current = libc.prototypes.get(name)
        if current is None or (not current.variadic and len(current.args) == len(proto.args)):
            libc.set_prototype(name, proto)
