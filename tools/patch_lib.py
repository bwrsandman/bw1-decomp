#!/usr/bin/env python3
"""Copy a static library, giving its members the bytes of the ones the game linked.

    python tools/patch_lib.py <library id> <library> <output>

The build links the static libraries the user supplies (configure.py `static_libs`). Where the
release the game linked has not turned up, the nearest one stands in and the rows below rewrite
the bytes its members differ in, in place. The copy is what the link searches and what the
members objdiff and the split read are extracted from, so a member that is linked is also the
one the report compares.
"""

import argparse
from pathlib import Path
import sys

from decomp_binary import Coff

# libircmt.lib is Intel C++ 5.0.115's (build 010525Z); BW1 linked the 5.0.1 beta's (build
# 010214Z), which has not turned up. The images hold cpu_disp_mt.obj, the one member the game
# takes, as the library has it but for these bytes, which seem to be differences in codegen
# between the two compilers. The member's exestr banner differs as well, in length:
# tools/post_link_patch.py rewrites that one in the image.
# Each row is a symbol, an offset from it, the library's bytes and the shipped ones.
LIBIRCMT_CPU_DISP = (
    ("_catch_illegal_instruction", 0x03, b"\x83\xec\x08", b"\x83\xc4\xf8"),  # sub esp,8       -> add esp,-8
    ("___intel_cpu_indicator_init", 0x2A, b"\x89\x45\xfc", b"\x89\x45\xf8"),  # mov [ebp-4],eax -> mov [ebp-8],eax
    ("___intel_cpu_indicator_init", 0x2D, b"\x89\x55\xf8", b"\x89\x55\xfc"),  # mov [ebp-8],edx -> mov [ebp-4],edx
    ("___intel_cpu_indicator_init", 0x35, b"\xc7\x45\xfc", b"\xc7\x45\xf8"),  # mov [ebp-4],0   -> mov [ebp-8],0
    ("___intel_cpu_indicator_init", 0x3C, b"\xc7\x45\xf8", b"\xc7\x45\xfc"),  # mov [ebp-8],0   -> mov [ebp-4],0
    ("___intel_cpu_indicator_init", 0x43, b"\x8b\x55\xfc", b"\x8b\x55\xf8"),  # mov edx,[ebp-4] -> mov edx,[ebp-8]
    ("___intel_cpu_indicator_init", 0x70, b"\x8b\x55\xf8", b"\x8b\x55\xfc"),  # mov edx,[ebp-8] -> mov edx,[ebp-4]
    ("___intel_cpu_indicator_init", 0x97, b"\x8b\x55\xf8", b"\x8b\x55\xfc"),  # mov edx,[ebp-8] -> mov edx,[ebp-4]
    ("___intel_cpu_indicator_init", 0xD8, b"\x8b\x55\xf8", b"\x8b\x55\xfc"),  # mov edx,[ebp-8] -> mov edx,[ebp-4]
)

# Library id (configure.py `static_libs`) -> member, as `llvm-ar t` names it -> rows.
SUBSTITUTIONS = {
    "libircmt": {"cpu_disp_mt.obj": LIBIRCMT_CPU_DISP},
}


def members(data):
    """(name, offset, size) of each object in a COFF archive (.lib)."""
    if data[:8] != b"!<arch>\n":
        raise SystemExit("not a COFF archive")
    long_names = b""
    offset = 8
    while offset + 60 <= len(data):
        name = data[offset : offset + 16].rstrip()
        size = int(data[offset + 48 : offset + 58])
        offset += 60
        if name == b"//":
            long_names = data[offset : offset + size]
        elif name.startswith(b"/") and name[1:].isdigit():
            start = int(name[1:])
            yield long_names[start : long_names.index(b"\0", start)].decode("latin-1"), offset, size
        elif name != b"/":
            yield name.rstrip(b"/").decode("latin-1"), offset, size
        offset += size + (size & 1)


def substitute(data, substitutions):
    """`data` (a COFF archive) with each member's rows applied. A row whose bytes are the shipped
    ones already is left alone, so the library the game linked passes through unchanged."""
    out = bytearray(data)
    missing = set(substitutions)
    for member, offset, size in members(data):
        if member not in substitutions:
            continue
        missing.discard(member)
        obj = Coff(data[offset : offset + size])
        defined = {symbol.name: symbol for symbol in obj.symbols.values() if symbol.section > 0}
        for name, delta, linked, shipped in substitutions[member]:
            if name not in defined:
                raise SystemExit(f"{member}: no symbol {name}")
            symbol = defined[name]
            at = offset + obj.section(symbol.section).raw_offset + symbol.value + delta
            found = bytes(out[at : at + len(linked)])
            if found == shipped:
                continue
            if found != linked:
                raise SystemExit(f"{member} {name}+{delta:#x}: found {found.hex()}, expected {linked.hex()}")
            out[at : at + len(shipped)] = shipped
    if missing:
        raise SystemExit(f"no member {', '.join(sorted(missing))}")
    return bytes(out)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("library_id", choices=sorted(SUBSTITUTIONS), help="the library's id in configure.py `static_libs`")
    p.add_argument("library", type=Path, help="the library as supplied")
    p.add_argument("output", type=Path, help="the build's copy")
    args = p.parse_args()
    args.output.write_bytes(substitute(args.library.read_bytes(), SUBSTITUTIONS[args.library_id]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
