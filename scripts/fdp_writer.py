"""Build inputs for libFuzzer targets that read them with LLVM's FuzzedDataProvider.

FuzzedDataProvider takes byte strings from the front of the input and integers from the
back, most significant byte first. FdpWriter records both streams in the order a target
consumes them, and build() lays them out so the target reads back exactly these values.
"""


def _range_bytes(lo, hi, bits):
    """Bytes ConsumeIntegralInRange<T>(lo, hi) reads, for a T of `bits` bits."""
    span, n = hi - lo, 0
    while n * 8 < bits and (span >> (n * 8)) > 0:
        n += 1
    return n


class FdpWriter:
    def __init__(self):
        self.front = bytearray()
        self.back = bytearray()  # in consumption order

    def integral(self, value, lo, hi, bits=64):
        """ConsumeIntegralInRange<T>(lo, hi) == value, T has `bits` bits."""
        if not lo <= value <= hi:
            raise ValueError(f"{value} outside [{lo}, {hi}]")
        n = _range_bytes(lo, hi, bits)
        self.back += (value - lo).to_bytes(n, "big") if n else b""
        return self

    def boolean(self, value):
        """ConsumeBool()."""
        return self.integral(1 if value else 0, 0, 255, 8)

    def raw(self, data):
        """ConsumeBytes(len(data)) or ConsumeFixedLengthByteVector(len(data))."""
        self.front += data
        return self

    def random_length(self, data, max_length):
        """ConsumeRandomLengthString(max_length) / ConsumeRandomLengthByteVector(max_length) == data."""
        if len(data) > max_length:
            raise ValueError("data longer than max_length")
        self.front += bytes(data).replace(b"\\", b"\\\\")
        if len(data) < max_length:
            self.front += b"\\\x00"  # backslash + any other byte ends the string
        return self

    def build(self):
        return bytes(self.front) + bytes(reversed(self.back))


SCRIPT_BUFFER = 128  # ConsumeScript's scratch buffer (src/test/fuzz/util.cpp)
CALL_INSERT_RAW, CALL_MUTATE_BUFFER, N_SCRIPT_CALLS = 0, 3, 7


def consume_script(w, script):
    """Make ConsumeScript(fdp, maybe_p2wsh=false) return exactly `script`.

    Each chunk of at most 128 bytes is written into the scratch buffer ("mutate the buffer")
    and then inserted raw ("insert byte vector directly").
    """
    for i in range(0, len(script), SCRIPT_BUFFER):
        chunk = script[i:i + SCRIPT_BUFFER]
        w.boolean(True).integral(CALL_MUTATE_BUFFER, 0, N_SCRIPT_CALLS - 1)
        w.random_length(chunk, SCRIPT_BUFFER)
        w.boolean(True).integral(CALL_INSERT_RAW, 0, N_SCRIPT_CALLS - 1)
        w.integral(len(chunk), 0, SCRIPT_BUFFER, 32)
    w.boolean(False)
    return w
