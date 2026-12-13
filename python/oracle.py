"""Native mirror of Biham Lens's conditional toy-SPN recovery game."""

import secrets

INPUT_DIFFERENCE = 0x01
TARGET_DIFFERENCE = 0x12
PAIR_COUNT = 128
SBOX = (0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7)
INVERSE = tuple(SBOX.index(value) for value in range(16))
PERMUTATION = (7, 3, 6, 2, 5, 1, 4, 0)


class GameError(Exception):
    pass


def _subkeys(master_key):
    key = master_key & 0xFFFF
    output = []
    for _ in range(5):
        output.append(key & 0xFF)
        key = ((key << 4) | (key >> 12)) & 0xFFFF
    return tuple(output)


def _sbox_byte(value):
    return (SBOX[value >> 4] << 4) | SBOX[value & 15]


def _inverse_byte(value):
    return (INVERSE[value >> 4] << 4) | INVERSE[value & 15]


def _permute(value):
    output = 0
    for source, destination in enumerate(PERMUTATION):
        output |= ((value >> source) & 1) << destination
    return output


def encrypt(master_key, plaintext):
    state = plaintext & 0xFF
    keys = _subkeys(master_key)
    for round_number in range(4):
        state = _sbox_byte(state ^ keys[round_number])
        if round_number != 3:
            state = _permute(state)
    return state ^ keys[4]


def complete_codebook(master_key):
    return tuple({
        "p1": p1,
        "p2": p1 ^ INPUT_DIFFERENCE,
        "c1": encrypt(master_key, p1),
        "c2": encrypt(master_key, p1 ^ INPUT_DIFFERENCE),
    } for p1 in range(0, 256, 2))


def recover_profile(pairs):
    scores = []
    for candidate in range(256):
        score = sum(
            (_inverse_byte(pair["c1"] ^ candidate) ^ _inverse_byte(pair["c2"] ^ candidate)) == TARGET_DIFFERENCE
            for pair in pairs
        )
        scores.append(score)
    highest = max(scores)
    return tuple(index for index, score in enumerate(scores) if score == highest), highest


def eligible(master_key, pairs=None):
    pairs = complete_codebook(master_key) if pairs is None else pairs
    leaders, _ = recover_profile(pairs)
    return leaders == (_subkeys(master_key)[4],)


def _sample_master_key():
    for _ in range(65_536):
        candidate = secrets.randbelow(65_536)
        pairs = complete_codebook(candidate)
        if eligible(candidate, pairs):
            return candidate, pairs
    raise GameError("random source did not produce a key in the declared teaching distribution")


class RecoverGame:
    def __init__(self, master_key=None):
        if master_key is None:
            self._master_key, self._pairs = _sample_master_key()
        else:
            if type(master_key) is not int or not 0 <= master_key <= 0xFFFF:
                raise GameError("master_key must be a 16-bit integer")
            self._master_key = master_key
            self._pairs = complete_codebook(master_key)
            if not eligible(master_key, self._pairs):
                raise GameError("master_key is outside the declared teaching distribution")
        self._expected = _subkeys(self._master_key)[4]
        self._info_calls = 0
        self._pair_calls = 0
        self._failure = None
        self._closed = False

    def _check(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("this game has ended")

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def info(self, argument):
        self._check()
        if argument is not None:
            self._fail("call info(None)")
        self._info_calls += 1
        if self._info_calls > 1:
            self._fail("info may be called once")
        return {
            "input_difference": INPUT_DIFFERENCE,
            "target_difference": TARGET_DIFFERENCE,
            "pair_count": PAIR_COUNT,
            "key_distribution": "uniform 16-bit master keys conditioned on a unique correct highest-bias K4",
        }

    def pairs(self, argument):
        self._check()
        if argument is not None:
            self._fail("call pairs(None)")
        self._pair_calls += 1
        if self._pair_calls > 1:
            self._fail("pairs may be called once")
        return tuple(dict(pair) for pair in self._pairs)

    def finish(self, answer):
        self._check()
        if type(answer) is not bytes:
            self._fail("recover(oracle) must return bytes")
        if len(answer) != 1:
            self._fail("recover(oracle) must return exactly one byte")
        self._closed = True
        return answer[0] == self._expected


def create_game(master_key=None):
    return RecoverGame(master_key)

