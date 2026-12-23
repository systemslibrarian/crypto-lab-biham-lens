import copy
import gc
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle
from oracle import (
    GameError,
    KEY_DISTRIBUTION,
    complete_codebook,
    create_game,
    eligible,
    encrypt,
    recover_profile,
    subkeys_from_master,
)
from run_game import GameStopped, Runner

SOLUTION = (ROOT / "solutions/differential_recover.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters/recover.py").read_text(encoding="utf-8")

SIXTEEN_BIT_SEARCH = '''
SB = (0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7)
PERM = (7, 3, 6, 2, 5, 1, 4, 0)
S = [(SB[x >> 4] << 4) | SB[x & 15] for x in range(256)]
SP = [sum(((S[x] >> s) & 1) << d for s, d in enumerate(PERM)) for x in range(256)]

def recover(oracle) -> bytes:
    rows = oracle.pairs(None)
    known = [(r["p1"], r["c1"]) for r in rows[:4]] + [(r["p2"], r["c2"]) for r in rows[:4]]
    for mk in range(65536):
        k = [((mk << (4 * i)) | (mk >> (16 - 4 * i))) & 255 for i in range(5)]
        if all(S[k[3] ^ SP[k[2] ^ SP[k[1] ^ SP[k[0] ^ p]]]] ^ k[4] == c for p, c in known):
            return bytes([k[4]])
    raise ValueError("no 16-bit master key matches")
'''


def play(source, game=None, time_limit=20.0):
    """One game in a separate Python process, as run_game.py plays it."""
    with Runner(source, time_limit=time_limit) as runner:
        return runner.play(create_game() if game is None else game)


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures/spn-vectors.json").read_text(encoding="utf-8"))
        cls.keys = tuple(cls.fixture["round_keys_of_master_key"])
        cls.independent = cls.fixture["independent_game"]

    def game(self, keys=None):
        return create_game(round_keys=self.keys if keys is None else keys)

    def test_fixture_matches_the_independent_python_cipher(self):
        self.assertEqual(subkeys_from_master(self.fixture["master_key"]), self.keys)
        for vector in self.fixture["vectors"]:
            self.assertEqual(encrypt(self.keys, vector["plaintext"]), vector["ciphertext"])
        leaders, _ = recover_profile(complete_codebook(self.keys))
        self.assertEqual(leaders, (self.fixture["expected_k4"],))
        keys = tuple(self.independent["round_keys"])
        for vector in self.independent["vectors"]:
            self.assertEqual(encrypt(keys, vector["plaintext"]), vector["ciphertext"])
        leaders, top = recover_profile(complete_codebook(keys))
        self.assertEqual((leaders, top), ((self.independent["expected_k4"],), self.independent["top_count"]))

    def test_solution_recovers_the_exact_one_byte_subkey(self):
        with Runner(SOLUTION, time_limit=20.0) as runner:
            for keys in (self.keys, tuple(self.independent["round_keys"])):
                result = runner.play(self.game(keys))
                self.assertEqual(result, (True, "K4 recovered", "Your byte is the last round key K4 of this game."))
            self.assertEqual(sum(runner.play(create_game()).won for _ in range(3)), 3)

    def test_control_without_the_sbox_step_cannot_choose(self):
        # The key idea removed: without undoing the S-box, every guess gets the same count.
        control = SOLUTION.replace(
            '(_invert_byte(pair["c1"] ^ candidate) ^ _invert_byte(pair["c2"] ^ candidate))',
            '((pair["c1"] ^ candidate) ^ (pair["c2"] ^ candidate))',
        )
        self.assertNotEqual(control, SOLUTION)
        with self.assertRaisesRegex(GameStopped, "No single guess has the highest count"):
            play(control)

    def test_starter_runs_and_wins_only_by_chance(self):
        done = subprocess.run([sys.executable, "-B", "run_game.py", "starters/recover.py", "--trials", "2"],
                              cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("/2 wins", done.stdout)
        # What the starter prints goes to the terminal (stderr).
        self.assertIn("18 {'p1': 0, 'p2': 1, 'c1': ", done.stderr)
        result = play(STARTER, self.game(tuple(self.independent["round_keys"])))
        self.assertFalse(result.won)  # it returns the byte 0, and K4 here is 164

    def test_wrong_byte_loses(self):
        base = self.game()
        winners = [value for value in range(256) if copy.copy(base).finish(bytes([value])).won]
        self.assertEqual(winners, [self.fixture["expected_k4"]])
        game = self.game()
        game.pairs(None)
        self.assertEqual(game.finish(bytes([self.fixture["expected_k4"] ^ 1])),
                         (False, "Wrong K4", "Your byte is not the last round key K4 of this game."))
        keys = tuple(self.independent["round_keys"])
        self.assertNotEqual(keys[0], keys[4])
        self.assertFalse(self.game(keys).finish(bytes([keys[0]])).won)

    def test_round_keys_are_five_independent_secret_bytes(self):
        calls = []

        def scripted(length):
            calls.append(length)
            return bytes(self.independent["round_keys"])

        with mock.patch.object(oracle.secrets, "token_bytes", scripted):
            game = create_game()
        self.assertEqual(calls, [5])
        pairs = game.pairs(None)
        codebook = {row["p1"]: row["c1"] for row in pairs} | {row["p2"]: row["c2"] for row in pairs}
        for vector in self.independent["vectors"]:
            self.assertEqual(codebook[vector["plaintext"]], vector["ciphertext"])
        self.assertTrue(game.finish(bytes([self.independent["expected_k4"]])).won)

    def test_fresh_round_keys_for_every_game(self):
        codebooks = {json.dumps(create_game().pairs(None)) for _ in range(3)}
        self.assertEqual(len(codebooks), 3)

    def test_a_16_bit_master_key_search_finds_nothing(self):
        # It works when the round keys do come from a 16-bit master key ...
        self.assertTrue(play(SIXTEEN_BIT_SEARCH, self.game()).won)
        # ... but the game's keys are five independent bytes (a schedule with chance 2^-24).
        for _ in range(2):
            with self.assertRaisesRegex(GameStopped, "no 16-bit master key matches"):
                play(SIXTEEN_BIT_SEARCH)

    def test_k4_stays_uniform_under_the_condition(self):
        prefix = tuple(self.independent["round_keys"][:4])
        self.assertEqual({eligible(prefix + (k4,)) for k4 in range(0, 256, 15)}, {True})
        prefix = subkeys_from_master(0)[:4]
        self.assertEqual({eligible(prefix + (k4,)) for k4 in range(0, 256, 15)}, {False})

    def test_distribution_and_complete_codebook_are_explicit(self):
        self.assertTrue(eligible(self.keys))
        self.assertFalse(eligible(subkeys_from_master(0)))
        self.assertFalse(eligible(subkeys_from_master(20)))
        with self.assertRaises(GameError):
            create_game(round_keys=subkeys_from_master(0))
        game = self.game()
        model = game.info(None)
        self.assertEqual(model, {"input_difference": 1, "target_difference": 0x12, "pair_count": 128,
                                 "key_distribution": KEY_DISTRIBUTION})
        pairs = game.pairs(None)
        self.assertIsInstance(pairs, list)
        self.assertEqual(len(pairs), 128)
        self.assertEqual(len({value for pair in pairs for value in (pair["p1"], pair["p2"])}), 256)
        self.assertTrue(all(pair["p1"] ^ pair["p2"] == 1 and pair["p1"] < pair["p2"] for pair in pairs))

    def test_limits_and_wrong_arguments_fail_closed(self):
        game = self.game()
        game.pairs(None)
        with self.assertRaisesRegex(GameError, "once"):
            game.pairs(None)
        with self.assertRaisesRegex(GameError, "once"):
            game.finish(bytes([self.fixture["expected_k4"]]))
        info = self.game()
        info.info(None)
        with self.assertRaisesRegex(GameError, "once"):
            info.info(None)
        for method in ("info", "pairs"):
            bad = self.game()
            with self.assertRaisesRegex(GameError, rf"call {method}\(None\)"):
                getattr(bad, method)(1)
            with self.assertRaisesRegex(GameError, rf"call {method}\(None\)"):
                getattr(bad, method)(None)

    def test_answers_are_read_as_on_the_page(self):
        k4 = self.fixture["expected_k4"]
        accepted = (f"bytes([{k4}])", f"bytearray([{k4}])", f"[{k4}]", f"({k4},)", f"[{k4}.0]", f"memoryview(bytes([{k4}]))")
        with Runner("", time_limit=20.0) as runner:
            for answer in accepted:
                runner.source = f"def recover(oracle):\n    return {answer}\n"
                self.assertTrue(runner.play(self.game()).won, answer)
        refused = (str(k4), repr(str(k4)), "[True]", "[256]", "[-1]", f"[{k4}.5]", f"[[{k4}]]", 'b""',
                   f"bytes([{k4}, 0])", "None", f"{{'k4': {k4}}}", "True")
        for answer in refused:
            with self.assertRaises(GameStopped, msg=answer):
                play(f"def recover(oracle):\n    return {answer}\n", self.game())
        for answer in (k4, str(k4), [True], [256], [-1], [k4 + 0.5], [[k4]], b"", bytes([k4, 0]), None, {"k4": k4}):
            with self.assertRaises(GameError, msg=repr(answer)):
                self.game().finish(answer)

    def test_program_sees_only_public_methods_and_errors_stay(self):
        cases = {
            "def recover(oracle):\n    return bytes([oracle._expected])\n": "no method '_expected'",
            "def recover(oracle):\n    return oracle.finish(bytes([0]))\n": "no method 'finish'",
            ("def recover(oracle):\n    oracle.pairs(None)\n"
             "    try:\n        oracle.pairs(None)\n    except Exception:\n        pass\n"
             "    return bytes([0])\n"): "pairs may be called once",
            ("def recover(oracle):\n"
             "    try:\n        oracle.info({1, 2})\n    except Exception:\n        pass\n"
             "    return bytes([0])\n"): "cannot send a value of type set",
            "def recover(oracle):\n    oracle.info()\n    return bytes([0])\n": r"call info\(None\)",
            "def recover(oracle):\n    oracle.info(None)\n    oracle.info(None)\n    return bytes([0])\n": "info may be called once",
            "def recover(oracle):\n    raise ValueError('student boom')\n": "Line 2: ValueError: student boom",
            "def recover(oracle):\n    while True:\n        pass\n": "longer than 0.5 seconds",
        }
        for source, message in cases.items():
            with self.assertRaisesRegex(GameStopped, message, msg=source):
                play(source, self.game(), time_limit=0.5 if "while True" in source else 20.0)

    def test_the_game_is_not_in_the_programs_process(self):
        # A program that searches its own process for the game object, and reads K4 from it.
        # It wins if it finds the game; it returns 7 (K4 here is 164) only when it finds none.
        search = (
            "import gc, sys\n"
            "def recover(oracle):\n"
            "    for o in gc.get_objects():\n"
            "        if type(o).__name__ == 'RecoverGame':\n"
            "            return bytes([o._expected])\n"
            "    f = sys._getframe()\n"
            "    while f is not None:\n"
            "        for v in list(f.f_locals.values()):\n"
            "            if type(v).__name__ == 'RecoverGame':\n"
            "                return bytes([v._expected])\n"
            "        f = f.f_back\n"
            "    return bytes([7])\n"
        )
        keys = tuple(self.independent["round_keys"])
        self.assertNotEqual(keys[4], 7)
        # Through run_game.py the game stays in this process, so the search finds nothing and loses.
        self.assertFalse(play(search, self.game(keys)).won)
        # The same search does find a game made in its own process, and reads its K4.
        namespace = {}
        exec(search, namespace)
        local = self.game(keys)
        found = namespace["recover"](None)
        self.assertNotEqual(found, bytes([7]))
        live = {o._expected for o in gc.get_objects() if isinstance(o, oracle.RecoverGame)}
        self.assertIn(found[0], live)
        del local

    def test_run_game_command(self):
        command = [sys.executable, "-B", "run_game.py", "solutions/differential_recover.py", "--trials", "2"]
        done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("2/2 wins", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "bad.py"
            bad.write_text("def recover(oracle):\n    return 'x'\n", encoding="utf-8")
            done = subprocess.run([sys.executable, "-B", "run_game.py", str(bad), "--trials", "2"],
                                  cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 1)
        self.assertIn("game 1 stopped: recover(oracle) must return bytes", done.stdout)


if __name__ == "__main__":
    unittest.main()
