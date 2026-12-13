_SBOX = (0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7)
_INVERSE = tuple(_SBOX.index(value) for value in range(16))


def _invert_byte(value):
    return (_INVERSE[value >> 4] << 4) | _INVERSE[value & 15]


def recover(oracle) -> bytes:
    model = oracle.info(None)
    pairs = oracle.pairs(None)
    target = model["target_difference"]
    scored = []
    for candidate in range(256):
        score = sum(
            (_invert_byte(pair["c1"] ^ candidate) ^ _invert_byte(pair["c2"] ^ candidate)) == target
            for pair in pairs
        )
        scored.append((score, candidate))
    highest = max(score for score, _ in scored)
    leaders = [candidate for score, candidate in scored if score == highest]
    if len(leaders) != 1:
        raise ValueError("The public codebook did not produce one highest-bias K4 candidate.")
    return bytes([leaders[0]])

