# Biham Lens Python Challenge kit

## Start here

1. Open `starters/recover.py`. It runs, but it always returns the byte 0.
2. Fill in the `# TODO` so that `recover(oracle)` returns the last round key K4.
3. Play fresh games and count your wins:

```bash
python3 run_game.py starters/recover.py
python3 run_game.py solutions/differential_recover.py --trials 20
```

You need Python 3.10 or newer and nothing else.

## The cipher

The lab's toy cipher works on one byte (8 bits). It has four rounds. Each round
XORs a round key, then applies the weak 4-bit S-box to both halves of the byte:

```
S-box:  E 4 D 1 2 F B 8 3 A 6 C 5 9 0 7   (input 0 to F, in hex)
```

Rounds 1 to 3 then move the bits: bit i goes to position (7, 3, 6, 2, 5, 1, 4, 0)[i].
Round 4 has no bit move. At the end, the cipher XORs the last round key K4.
So the last round ends with `c = S(x) XOR K4`.

In the lab's Differential Trace and Live Attack tabs, one 16-bit master key
gives all five round keys, so a program could simply try all 65,536 master
keys. In this game, the five round keys K0 to K4 are independent random bytes
(2^40 keys), far too many to try one by one.

## The game

Write `def recover(oracle) -> bytes:` and return exactly one byte, for example
`bytes([k4])`. A list of one number, such as `[k4]`, is also read as one byte,
as on the page. Your program can call:

- `oracle.info(None)`, once: a dict with `input_difference` (1),
  `target_difference` (18, that is 0x12), `pair_count` (128) and
  `key_distribution` (a sentence that says how the keys are chosen);
- `oracle.pairs(None)`, once: a list of 128 dicts. Each has four integers from
  0 to 255: `p1` and `p2` (two plaintexts with `p1 XOR p2 = 1`) and `c1` and
  `c2` (their ciphertexts). Every one-byte plaintext appears exactly once.

Each game draws five new random round keys with Python's `secrets` module. It
keeps them only if this count has one top guess and that guess is K4: for each
of the 256 guesses of K4, undo the last key XOR and the S-box on `c1` and `c2`,
and count the pairs whose two results differ by 0x12. Otherwise it draws again.

You win a game if your byte is K4. A byte chosen without looking at the pairs
wins 1 game in 256 on average. The condition above does not depend on K4, so K4
is still uniformly random. The worked solution wins every game.

A second call to a method, a wrong argument, a wrong return type, an exception
or a game longer than 4 seconds ends the game as an error, never as a win, even
when your program catches the error. Like the page, `run_game.py` then stops
the batch.

## What is in the kit

- `starters/recover.py`: the program to complete.
- `solutions/differential_recover.py`: the worked solution, with comments.
- `run_game.py`: plays fresh games with your program and prints the wins and
  the 95% Wilson interval, as on the page. Your program runs in a separate
  Python process, so it cannot see the round keys, and each game may take at
  most 4 seconds, as on the page. What your program prints appears in the
  terminal.
- `oracle.py`: the game. It decides every answer in the same way as the page.
- `fixtures/spn-vectors.json`: test vectors made with a separate script.
- `tests/test_kit.py`: the kit's own tests. Run them with
  `python3 -m unittest discover -s tests -v`.
