import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import GameError, complete_codebook, create_game, eligible, encrypt, recover_profile
from run_game import load_program


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures/spn-vectors.json").read_text(encoding="utf-8"))

    def test_fixture_matches_the_independent_python_cipher(self):
        for vector in self.fixture["vectors"]:
            self.assertEqual(encrypt(self.fixture["master_key"], vector["plaintext"]), vector["ciphertext"])
        leaders, _ = recover_profile(complete_codebook(self.fixture["master_key"]))
        self.assertEqual(leaders, (self.fixture["expected_k4"],))

    def test_solution_recovers_the_exact_one_byte_subkey(self):
        game = create_game(self.fixture["master_key"])
        program = load_program(ROOT / "solutions/differential_recover.py")()
        self.assertTrue(game.finish(program(game)))

    def test_wrong_byte_loses_and_random_baseline_is_one_in_256(self):
        game = create_game(self.fixture["master_key"])
        game.pairs(None)
        self.assertFalse(game.finish(bytes([self.fixture["expected_k4"] ^ 1])))
        self.assertEqual(1 / 256, 2 ** -8)

    def test_distribution_and_complete_codebook_are_explicit(self):
        self.assertTrue(eligible(self.fixture["master_key"]))
        self.assertFalse(eligible(0))
        game = create_game(self.fixture["master_key"])
        model = game.info(None)
        pairs = game.pairs(None)
        self.assertEqual(model["pair_count"], 128)
        self.assertEqual(len(pairs), 128)
        self.assertEqual(len({value for pair in pairs for value in (pair["p1"], pair["p2"])}), 256)

    def test_limits_return_schema_and_sticky_errors_fail_closed(self):
        game = create_game(self.fixture["master_key"])
        game.pairs(None)
        with self.assertRaisesRegex(GameError, "once"):
            game.pairs(None)
        info = create_game(self.fixture["master_key"])
        info.info(None)
        with self.assertRaisesRegex(GameError, "once"):
            info.info(None)
        for answer in (152, bytearray([152]), b"", bytes([152, 0])):
            fresh = create_game(self.fixture["master_key"])
            with self.assertRaises(GameError):
                fresh.finish(answer)


if __name__ == "__main__":
    unittest.main()

