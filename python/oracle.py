"""Python version of the Biham Lens Challenge: find the toy cipher's last round key K4.

For this classroom game only. It decides every answer in the same way as the
page: the same keys, limits, refusals and order of checks.
"""

import secrets
from collections import namedtuple

EXERCISES = ("spn-k4-recovery",)
INPUT_DIFFERENCE = 0x01
TARGET_DIFFERENCE = 0x12
PAIR_COUNT = 128
ROUND_KEY_COUNT = 5
KEY_DISTRIBUTION = (
    "five independent random round-key bytes K0 to K4, kept only if the 0x12 count "
    "over all 128 pairs has one top guess and it is K4"
)
SBOX = (0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7)
INVERSE = tuple(SBOX.index(value) for value in range(16))
PERMUTATION = (7, 3, 6, 2, 5, 1, 4, 0)

Result = namedtuple("Result", "won title detail")


class GameError(Exception):
    pass


def subkeys_from_master(master_key):
    """The lab's exhibits: five round keys from one 16-bit master key (rotate left by 4)."""
    key = master_key & 0xFFFF
    output = []
    for _ in range(ROUND_KEY_COUNT):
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


def encrypt(round_keys, plaintext):
    state = plaintext & 0xFF
    for round_number in range(4):
        state = _sbox_byte(state ^ round_keys[round_number])
        if round_number != 3:
            state = _permute(state)
    return state ^ round_keys[4]


def complete_codebook(round_keys):
    return tuple({
        "p1": p1,
        "p2": p1 ^ INPUT_DIFFERENCE,
        "c1": encrypt(round_keys, p1),
        "c2": encrypt(round_keys, p1 ^ INPUT_DIFFERENCE),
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


def eligible(round_keys, pairs=None):
    pairs = complete_codebook(round_keys) if pairs is None else pairs
    leaders, _ = recover_profile(pairs)
    return leaders == (round_keys[4],)


def _sample_round_keys():
    for _ in range(65_536):
        candidate = tuple(secrets.token_bytes(ROUND_KEY_COUNT))
        pairs = complete_codebook(candidate)
        if eligible(candidate, pairs):
            return candidate, pairs
    raise GameError("the random source did not give a key that the game may use")


def _read_answer(answer):
    """The page's rule: bytes, or a list of whole numbers from 0 to 255, of length exactly 1."""
    if isinstance(answer, (bytes, bytearray, memoryview)):
        values = list(bytes(answer))
    elif isinstance(answer, (list, tuple)):
        values = []
        for index, item in enumerate(answer):
            if isinstance(item, bool) or not isinstance(item, (int, float)) or item != int(item) or not 0 <= item <= 255:
                raise GameError(f"recover(oracle): byte {index} is not a whole number from 0 to 255")
            values.append(int(item))
    else:
        raise GameError(f"recover(oracle) must return bytes, such as bytes([k4]), but it returned {type(answer).__name__}")
    if len(values) != 1:
        raise GameError(f"Wrong length: recover(oracle) must return exactly 1 byte, but you sent {len(values)}")
    return values[0]


class RecoverGame:
    def __init__(self, round_keys=None):
        if round_keys is None:
            self._round_keys, self._pairs = _sample_round_keys()
        else:
            round_keys = tuple(round_keys)
            if len(round_keys) != ROUND_KEY_COUNT or not all(type(k) is int and 0 <= k <= 255 for k in round_keys):
                raise GameError("round_keys must be five numbers from 0 to 255")
            self._round_keys = round_keys
            self._pairs = complete_codebook(round_keys)
            if not eligible(round_keys, self._pairs):
                raise GameError("the game does not use these round keys: K4 is not the one top guess")
        self._expected = self._round_keys[4]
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
        """info(None): the public facts of the game. You may call it once."""
        self._check()
        self._info_calls += 1
        if self._info_calls > 1:
            self._fail("info may be called once")
        if argument is not None:
            self._fail("call info(None)")
        return {
            "input_difference": INPUT_DIFFERENCE,
            "target_difference": TARGET_DIFFERENCE,
            "pair_count": PAIR_COUNT,
            "key_distribution": KEY_DISTRIBUTION,
        }

    def pairs(self, argument):
        """pairs(None): all 128 pairs as dicts with the integers p1, p2, c1 and c2. You may call it once."""
        self._check()
        self._pair_calls += 1
        if self._pair_calls > 1:
            self._fail("pairs may be called once")
        if argument is not None:
            self._fail("call pairs(None)")
        return [dict(pair) for pair in self._pairs]

    def finish(self, answer):
        self._check()
        try:
            value = _read_answer(answer)
        except GameError as error:
            self._fail(str(error))
        self._closed = True
        if value == self._expected:
            return Result(True, "K4 recovered", "Your byte is the last round key K4 of this game.")
        return Result(False, "Wrong K4", "Your byte is not the last round key K4 of this game.")


def create_game(exercise=EXERCISES[0], round_keys=None):
    if exercise not in EXERCISES:
        raise GameError(f"unknown exercise {exercise!r}; this kit has {', '.join(EXERCISES)}")
    return RecoverGame(round_keys)
