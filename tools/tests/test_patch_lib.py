"""Run with python -m unittest discover -s tools/tests -p test_patch_lib.py.

tools/patch_lib.py on a small synthetic archive.
"""

from pathlib import Path
import struct
import sys
import unittest

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import patch_lib  # noqa: E402

CODE = b"\x55\x8b\xec\x83\xec\x08\xc9\xc3"
ROWS = (("_function", 0x03, b"\x83\xec\x08", b"\x83\xc4\xf8"),)
SHIPPED = b"\x55\x8b\xec\x83\xc4\xf8\xc9\xc3"


def coff(code, symbol=b"_functio", value=0):
    """An i386 object with one .text section, `code` after two bytes of padding, and one symbol."""
    raw = b"\x90\x90" + code
    header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 20 + 40 + len(raw), 1, 0, 0)
    section = struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(raw), 20 + 40, 0, 0, 0, 0, 0x60500020)
    name = b"\0\0\0\0" + struct.pack("<I", 4) if symbol is None else symbol
    strings = b"_function\0"
    return (header + section + raw + struct.pack("<8sIhHBB", name, 2 + value, 1, 0x20, 2, 0)
            + struct.pack("<I", 4 + len(strings)) + strings)


def member(name, body):
    header = name.ljust(16) + b"0".ljust(12) + b"".ljust(6) + b"".ljust(6) + b"0".ljust(8)
    return header + str(len(body)).encode().ljust(10) + b"`\n" + body + b"\n" * (len(body) & 1)


def archive(*objects):
    """A COFF archive of (name, object) pairs: names longer than 15 bytes go through the long
    names member, as lib.exe writes them."""
    long_names = b""
    out = b"!<arch>\n" + member(b"/", b"\0\0\0\0")
    bodies = []
    for name, body in objects:
        if len(name) > 15:
            bodies.append((b"/%d" % len(long_names), body))
            long_names += name + b"\0"
        else:
            bodies.append((name + b"/", body))
    if long_names:
        out += member(b"//", long_names)
    return out + b"".join(member(name, body) for name, body in bodies)


class Substitute(unittest.TestCase):
    def test_rewrites_only_the_listed_member(self):
        lib = archive((b"other.obj", coff(CODE, None)), (b"one.obj", coff(CODE, None)))
        out = patch_lib.substitute(lib, {"one.obj": ROWS})
        self.assertEqual(len(out), len(lib))
        self.assertEqual([i for i in range(len(lib)) if lib[i] != out[i]], [lib.rindex(CODE) + 4, lib.rindex(CODE) + 5])
        self.assertEqual(out.count(SHIPPED), 1)
        self.assertEqual(out.count(CODE), 1)

    def test_long_member_name(self):
        name = b"..\\build\\intel\\mt_obj\\one.obj"
        lib = archive((name, coff(CODE, None)))
        self.assertEqual([m[0] for m in patch_lib.members(lib)], [name.decode()])
        self.assertIn(SHIPPED, patch_lib.substitute(lib, {name.decode(): ROWS}))

    def test_shipped_bytes_pass_through(self):
        lib = archive((b"one.obj", coff(SHIPPED, None)))
        self.assertEqual(patch_lib.substitute(lib, {"one.obj": ROWS}), lib)

    def test_other_bytes_fail(self):
        lib = archive((b"one.obj", coff(b"\x55\x8b\xec\x83\xec\x0c\xc9\xc3", None)))
        with self.assertRaises(SystemExit) as error:
            patch_lib.substitute(lib, {"one.obj": ROWS})
        self.assertIn("found 83ec0c", str(error.exception))

    def test_missing_member_fails(self):
        lib = archive((b"other.obj", coff(CODE, None)))
        with self.assertRaises(SystemExit) as error:
            patch_lib.substitute(lib, {"one.obj": ROWS})
        self.assertIn("no member one.obj", str(error.exception))

    def test_missing_symbol_fails(self):
        lib = archive((b"one.obj", coff(CODE)))
        with self.assertRaises(SystemExit) as error:
            patch_lib.substitute(lib, {"one.obj": ROWS})
        self.assertIn("no symbol _function", str(error.exception))


if __name__ == "__main__":
    unittest.main()
