import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from fdp_writer import FdpWriter, consume_script  # noqa: E402


class Reader:
    """Line-by-line port of the FuzzedDataProvider methods the PQ targets use (LLVM FuzzedDataProvider.h)."""

    def __init__(self, data):
        self.data, self.pos, self.end = bytes(data), 0, len(data)

    def remaining(self):
        return self.end - self.pos

    def integral(self, lo, hi, bits=64):
        span, result, offset = hi - lo, 0, 0
        while offset < bits and (span >> offset) > 0 and self.remaining() != 0:
            self.end -= 1
            result = (result << 8) | self.data[self.end]
            offset += 8
        if span != (1 << 64) - 1:
            result %= span + 1
        return lo + result

    def boolean(self):
        return 1 & self.integral(0, 255, 8)

    def raw(self, n):
        n = min(n, self.remaining())
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def random_length(self, max_length):
        out = bytearray()
        while len(out) < max_length and self.remaining() != 0:
            c = self.data[self.pos]
            self.pos += 1
            if c == 0x5c and self.remaining() != 0:
                c = self.data[self.pos]
                self.pos += 1
                if c != 0x5c:
                    break
            out.append(c)
        return bytes(out)

    def script(self):
        """ConsumeScript restricted to the two calls consume_script() emits."""
        buf, script = bytearray(b"a" * 128), bytearray()
        while self.boolean():
            call = self.integral(0, 6)
            if call == 3:
                vec = self.random_length(128)
                buf[:len(vec)] = vec
            elif call == 0:
                script += buf[:self.integral(0, 128, 32)]
            else:
                raise AssertionError(f"unexpected call {call}")
        return bytes(script)


class FdpWriterTest(unittest.TestCase):
    def test_mixed_round_trip(self):
        w = FdpWriter().integral(2, 0, 2).raw(b"m" * 32).boolean(True).integral(7000, 0, 9000).raw(b"\\x")
        r = Reader(w.build())
        self.assertEqual(r.integral(0, 2), 2)
        self.assertEqual(r.raw(32), b"m" * 32)
        self.assertEqual(r.boolean(), 1)
        self.assertEqual(r.integral(0, 9000), 7000)
        self.assertEqual(r.raw(2), b"\\x")
        self.assertEqual(r.remaining(), 0)

    def test_signed_range_offset(self):
        r = Reader(FdpWriter().integral(-3, -10, 10, 32).build())
        self.assertEqual(r.integral(-10, 10, 32), -3)

    def test_random_length_escapes_backslash(self):
        for data in (b"", b"\\", b"a\\\\b", bytes(range(256))[:128], b"\\" * 128):
            w = FdpWriter().random_length(data, 128).raw(b"tail")
            r = Reader(w.build())
            self.assertEqual(r.random_length(128), data)
            self.assertEqual(r.raw(4), b"tail")

    def test_script_round_trip(self):
        script = bytes(range(256)) * 6 + b"\\\\end"
        w = consume_script(FdpWriter(), script).integral(3, 0, 8, 32)
        r = Reader(w.build())
        self.assertEqual(r.script(), script)
        self.assertEqual(r.integral(0, 8, 32), 3)
        self.assertEqual(r.remaining(), 0)

    def test_out_of_range_rejected(self):
        with self.assertRaises(ValueError):
            FdpWriter().integral(3, 0, 2)


if __name__ == "__main__":
    unittest.main()
