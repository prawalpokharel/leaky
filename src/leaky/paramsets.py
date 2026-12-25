"""Read H.264 and HEVC decoder parameter sets from their first bit to their last.

A parameter set tells the decoder how the picture is coded. It cannot be
rewritten without changing the picture, so leaky keeps it as it is. To keep
it from being used as a place to park other data, each one is parsed field by
field here. It passes only if every field is in range and the last field is
followed by the closing bit and nothing else. Rare options that leaky has no
reader for raise `Refuse`.
"""

from __future__ import annotations

from leaky.boxfile import Bits, Refuse

_HIGH_PROFILES = {100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135}


class _Reader(Bits):
    def flag(self) -> bool:
        return bool(self.take(1))

    def count(self, most: int) -> int:
        value = self.golomb()
        if value > most:
            raise Refuse("its decoder settings hold a value no encoder writes")
        return value

    def signed(self, most: int = 1 << 16) -> int:
        value = self.golomb()
        if value > 2 * most:
            raise Refuse("its decoder settings hold a value no encoder writes")
        return (value + 1) // 2 if value & 1 else -(value // 2)

    def more(self) -> bool:
        """True when there is real data left before the closing bit."""
        last = len(self.data) * 8 - 1
        while last >= 0 and not (self.data[last >> 3] >> (7 - (last & 7))) & 1:
            last -= 1
        return self.at < last

    def close(self) -> None:
        """The closing bit, then zeros to the end of the last byte, then nothing."""
        left = len(self.data) * 8 - self.at
        if not 1 <= left <= 8 or self.take(left) != 1 << (left - 1):
            raise Refuse("its decoder settings hold more than picture settings")


# ----------------------------------------------------------------- HEVC

def _tier(bits: _Reader, layers: int) -> None:
    bits.take(32)
    bits.take(32)
    bits.take(32)
    present = [(bits.flag(), bits.flag()) for _ in range(layers)]
    if layers:
        if bits.take(2 * (8 - layers)):
            raise Refuse("its decoder settings are not in a known layout")
    for profile, level in present:
        if profile:
            bits.take(32)
            bits.take(32)
            bits.take(24)
        if level:
            bits.take(8)


def _ordering(bits: _Reader, layers: int) -> None:
    for _ in range(layers + 1 if bits.flag() else 1):
        bits.count(16)
        bits.count(16)
        bits.count(1 << 30)


def _hevc_hrd(bits: _Reader, common: bool, layers: int) -> None:
    nal = vcl = parts = False
    if common:
        nal, vcl = bits.flag(), bits.flag()
        if nal or vcl:
            parts = bits.flag()
            if parts:
                bits.take(19)
            bits.take(8)
            if parts:
                bits.take(4)
            bits.take(15)
    for _ in range(layers + 1):
        steady = bits.flag() or bits.flag()
        slow = False
        if steady:
            bits.count(2047)
        else:
            slow = bits.flag()
        buffers = 0 if slow else bits.count(31)
        for _kind in range(int(nal) + int(vcl)):
            for _ in range(buffers + 1):
                bits.count(1 << 32)
                bits.count(1 << 32)
                if parts:
                    bits.count(1 << 32)
                    bits.count(1 << 32)
                bits.flag()


def _hevc_scaling(bits: _Reader) -> None:
    for size in range(4):
        for _matrix in range(0, 6, 3 if size == 3 else 1):
            if not bits.flag():
                bits.count(5)
            else:
                if size > 1:
                    bits.signed(255)
                for _ in range(min(64, 1 << (4 + (size << 1)))):
                    bits.signed(128)


def hevc_vps(data: bytes) -> None:
    bits = _Reader(data)
    bits.take(12)
    layers = bits.take(3)
    bits.take(1)
    if bits.take(16) != 0xFFFF:
        raise Refuse("its decoder settings are not in a known layout")
    _tier(bits, layers)
    _ordering(bits, layers)
    top = bits.take(6)
    for _ in range(bits.count(1023)):
        bits.take(top + 1)
    if bits.flag():
        bits.take(32)
        bits.take(32)
        if bits.flag():
            bits.count(1 << 32)
        for index in range(bits.count(1024)):
            bits.count(1023)
            _hevc_hrd(bits, bits.flag() if index else True, layers)
    if bits.flag():
        raise Refuse("its decoder settings use an extension leaky has no checklist for")
    bits.close()


def hevc_sps(data: bytes) -> tuple[int, int, int, int, int]:
    """Parse to the end. Returns (chroma format, width, height, luma depth - 8, chroma depth - 8)."""
    bits = _Reader(data)
    bits.take(4)
    layers = bits.take(3)
    bits.take(1)
    _tier(bits, layers)
    bits.count(15)
    chroma = bits.count(3)
    if chroma == 3:
        bits.flag()
    width, height = bits.count(65536), bits.count(65536)
    if bits.flag():
        for _ in range(4):
            bits.count(65536)
    depth = (bits.count(8), bits.count(8))
    order_bits = bits.count(12) + 4
    _ordering(bits, layers)
    for most in (3, 3, 3, 3, 4, 4):
        bits.count(most)
    if bits.flag() and bits.flag():
        _hevc_scaling(bits)
    bits.take(2)
    if bits.flag():
        bits.take(8)
        bits.count(2)
        bits.count(2)
        bits.flag()
    sets = bits.count(64)
    sizes: list[int] = []
    for index in range(sets):
        if index and bits.flag():
            bits.flag()
            bits.count(1 << 15)
            total = 0
            for _ in range(sizes[index - 1] + 1):
                if bits.flag() or bits.flag():
                    total += 1
            sizes.append(total)
        else:
            before, after = bits.count(16), bits.count(16)
            for _ in range(before + after):
                bits.count(1 << 15)
                bits.flag()
            sizes.append(before + after)
        if sizes[-1] > 16:
            raise Refuse("its decoder settings hold a value no encoder writes")
    if bits.flag():
        for _ in range(bits.count(32)):
            bits.take(order_bits + 1)
    bits.take(2)
    if bits.flag():
        _hevc_vui(bits, layers)
    if bits.flag():
        ranged = bits.flag()
        if bits.take(7):
            raise Refuse("its decoder settings use an extension leaky has no checklist for")
        if ranged:
            bits.take(9)
    bits.close()
    return chroma, width, height, depth[0], depth[1]


def _hevc_vui(bits: _Reader, layers: int) -> None:
    if bits.flag() and bits.take(8) == 255:
        bits.take(32)
    if bits.flag():
        bits.flag()
    if bits.flag():
        bits.take(4)
        if bits.flag():
            bits.take(24)
    if bits.flag():
        bits.count(5)
        bits.count(5)
    bits.take(3)
    if bits.flag():
        for _ in range(4):
            bits.count(65536)
    if bits.flag():
        bits.take(32)
        bits.take(32)
        if bits.flag():
            bits.count(1 << 32)
        if bits.flag():
            _hevc_hrd(bits, True, layers)
    if bits.flag():
        bits.take(3)
        bits.count(4095)
        bits.count(16)
        bits.count(16)
        bits.count(16)
        bits.count(16)


def hevc_pps(data: bytes) -> None:
    bits = _Reader(data)
    bits.count(63)
    bits.count(15)
    bits.take(7)
    bits.count(15)
    bits.count(15)
    bits.signed(64)
    bits.flag()
    skip = bits.flag()
    if bits.flag():
        bits.count(4)
    bits.signed(12)
    bits.signed(12)
    bits.take(4)
    tiles = bits.flag()
    bits.flag()
    if tiles:
        columns, rows = bits.count(64), bits.count(64)
        if not bits.flag():
            for _ in range(columns + rows):
                bits.count(8192)
        bits.flag()
    bits.flag()
    if bits.flag():
        bits.flag()
        if not bits.flag():
            bits.signed(6)
            bits.signed(6)
    if bits.flag():
        _hevc_scaling(bits)
    bits.flag()
    bits.count(4)
    bits.flag()
    if bits.flag():
        ranged = bits.flag()
        if bits.take(7):
            raise Refuse("its decoder settings use an extension leaky has no checklist for")
        if ranged:
            if skip:
                bits.count(3)
            bits.flag()
            if bits.flag():
                bits.count(4)
                for _ in range(bits.count(5) + 1):
                    bits.signed(12)
                    bits.signed(12)
            bits.count(8)
            bits.count(8)
    bits.close()


# ---------------------------------------------------------------- H.264

def _avc_scaling(bits: _Reader, size: int) -> None:
    last = following = 8
    for _ in range(size):
        if following:
            following = (last + bits.signed(128) + 256) % 256
        last = following or last


def _avc_hrd(bits: _Reader) -> None:
    buffers = bits.count(31)
    bits.take(8)
    for _ in range(buffers + 1):
        bits.count(1 << 32)
        bits.count(1 << 32)
        bits.flag()
    bits.take(20)


def avc_sps(data: bytes) -> int:
    """Parse to the end. `data` starts after the one-byte unit header. Returns the chroma format."""
    bits = _Reader(data)
    profile = bits.take(8)
    bits.take(16)
    bits.count(31)
    chroma = 1
    if profile in _HIGH_PROFILES:
        chroma = bits.count(3)
        if chroma == 3:
            bits.flag()
        bits.count(6)
        bits.count(6)
        bits.flag()
        if bits.flag():
            for index in range(8 if chroma != 3 else 12):
                if bits.flag():
                    _avc_scaling(bits, 16 if index < 6 else 64)
    bits.count(12)
    order = bits.count(2)
    if order == 0:
        bits.count(12)
    elif order == 1:
        bits.flag()
        bits.signed(1 << 31)
        bits.signed(1 << 31)
        for _ in range(bits.count(255)):
            bits.signed(1 << 31)
    bits.count(16)
    bits.flag()
    bits.count(1024)
    bits.count(1024)
    if not bits.flag():
        bits.flag()
    bits.flag()
    if bits.flag():
        for _ in range(4):
            bits.count(16384)
    if bits.flag():
        if bits.flag() and bits.take(8) == 255:
            bits.take(32)
        if bits.flag():
            bits.flag()
        if bits.flag():
            bits.take(4)
            if bits.flag():
                bits.take(24)
        if bits.flag():
            bits.count(5)
            bits.count(5)
        if bits.flag():
            bits.take(32)
            bits.take(32)
            bits.flag()
        nal = bits.flag()
        if nal:
            _avc_hrd(bits)
        vcl = bits.flag()
        if vcl:
            _avc_hrd(bits)
        if nal or vcl:
            bits.flag()
        bits.flag()
        if bits.flag():
            bits.flag()
            for most in (16, 16, 16, 16, 16, 16):
                bits.count(most)
    bits.close()
    return chroma


def avc_pps(data: bytes, chroma: int) -> None:
    bits = _Reader(data)
    bits.count(255)
    bits.count(31)
    bits.take(2)
    if bits.count(7):
        raise Refuse("its decoder settings use slice groups, which leaky has no checklist for")
    bits.count(31)
    bits.count(31)
    bits.take(3)
    bits.signed(64)
    bits.signed(64)
    bits.signed(12)
    bits.take(3)
    if bits.more():
        large = bits.flag()
        if bits.flag():
            for index in range(6 + (2 if chroma != 3 else 6) * int(large)):
                if bits.flag():
                    _avc_scaling(bits, 16 if index < 6 else 64)
        bits.signed(12)
    bits.close()
