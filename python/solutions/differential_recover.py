# Worked solution: find the last round key K4 with a differential attack.
#
# The last round of the toy cipher ends like this:  c = S(x) XOR K4
# (S works on each 4-bit half of the byte). If we guess K4 correctly,
# S_inverse(c XOR guess) gives back x, the value just before the last S-box.
# The game's plaintext pairs differ by 0x01. For some pairs, the two x values
# then differ by 0x12 (target_difference). With a wrong guess, 0x12 appears
# only by chance. So the right K4 is the guess with the highest count.

_SBOX = (0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7)
_INVERSE = tuple(_SBOX.index(value) for value in range(16))


def _invert_byte(value):
    # Undo the S-box on both 4-bit halves of one byte.
    return (_INVERSE[value >> 4] << 4) | _INVERSE[value & 15]


def recover(oracle) -> bytes:
    model = oracle.info(None)
    pairs = oracle.pairs(None)
    target = model["target_difference"]
    scored = []
    for candidate in range(256):
        # Undo the last key XOR and the last S-box on both ciphertexts,
        # then count the pairs whose difference is the target.
        score = sum(
            (_invert_byte(pair["c1"] ^ candidate) ^ _invert_byte(pair["c2"] ^ candidate)) == target
            for pair in pairs
        )
        scored.append((score, candidate))
    highest = max(score for score, _ in scored)
    leaders = [candidate for score, candidate in scored if score == highest]
    if len(leaders) != 1:
        raise ValueError("No single guess has the highest count.")
    return bytes([leaders[0]])
