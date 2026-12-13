# Biham Lens Python Challenge kit

Write `def recover(oracle) -> bytes:` and return exactly one byte: the toy
SPN's final mixing subkey K4. The game exposes:

- `oracle.info(None)`, once, with the public input difference, target
  pre-last-round difference, pair count, and conditional key distribution;
- `oracle.pairs(None)`, once, with all 128 distinct chosen-plaintext pairs as
  records containing `p1`, `p2`, `c1`, and `c2` bytes.

Every trial samples a fresh uniform 16-bit master key conditioned on the public
target producing a unique, correct highest-bias K4 over the complete codebook.
This teaching distribution makes the worked recovery exact; it is not a claim
about generic differential-attack success under uniform keys. A uniformly
random returned byte succeeds with probability 2^-8.

Run the dependency-free kit with the Python standard library:

```bash
python3 run_game.py solutions/differential_recover.py --trials 20
python3 -m unittest discover -s tests -v
```
