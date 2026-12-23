# crypto-lab-biham-lens

## What It Is

**Differential cryptanalysis** is a chosen-plaintext attack on block ciphers that exploits how plaintext differences propagate through encryption to recover key material. Co-invented by Eli Biham and Adi Shamir in 1990, it fundamentally transformed cryptography by proving that large key sizes and block sizes alone do not guarantee security — the underlying mathematical structure must be carefully designed. The first two panels demonstrate a statistical attack on a simplified 4-round SPN. The FEAL-4 panel applies round peeling to a published cipher with a probability-1 differential. The final Challenge lets students implement and measure the toy last-round recovery in Python.

The toy’s strong S-box is PRESENT’s S-box; the PRESENT tab runs the full PRESENT-80 cipher and its reversible key schedule.

## When to Use It

Differential cryptanalysis is relevant as a cryptanalytic tool in these scenarios:

- **Red-team cipher evaluation**: When assessing the strength of a new block cipher design, differential cryptanalysis is one of the first attacks to attempt; success indicates weak S-box selection or insufficient rounds. DES fell to this attack on 8 rounds out of 16.
- **Historical cipher analysis**: When reverse-engineering or analyzing older ciphers (pre-1990 designs) lacking differential resistance, this attack can break much of the cipher's strength faster than brute force.
- **Comparing data and work**. For full-round DES, Biham and Shamir report about 2^47 chosen plaintexts, 2^36 retained ciphertexts and 2^37 time for the analysis phase. Exhaustive search tests about 2^55 trial keys on average out of 2^56 possible keys. The toy experiment counts plaintext pairs and partial decryptions, which are different quantities.
- **Academic cryptanalysis**: For understanding how AES and Serpent use S-boxes and diffusion, while ARX designs such as ChaCha use addition, rotation and XOR. Each design needs its own differential analysis.
- **When NOT to use this demonstration as evidence of a break**: the displayed chosen-plaintext attack needs its stated oracle access and differential. Strong S-boxes and additional rounds can raise attack cost, but neither an S-box bound nor a generic round-count threshold proves immunity. Feasibility requires analysis of the complete cipher and attack model.
- **Do NOT treat the toy 4-round SPN here as a real cipher**: it is a teaching demo built to make the attack visible, not production-strength cryptography.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-biham-lens](https://systemslibrarian.github.io/crypto-lab-biham-lens/)**

The interactive browser demo lets you collect ciphertext pairs from a toy 4-round SPN cipher and run a real last-round key recovery attack. You choose plaintext differences, collect ~500 ciphertext pairs corresponding to those differences, and the demo analyzes the statistical bias in the resulting pairs to recover the last round's 8-bit subkey. The demo includes visualizations of how differences propagate through S-box substitution and bit permutation, interactive exploration of the Difference Distribution Table (DDT), and a historical timeline of the attack's discovery and impact.

## Exhibits

1. **Differential Trace** — follow one plaintext difference through every key XOR, S-box, and permutation.
2. **Live Attack** — collect chosen pairs, rank every final-byte candidate, and inspect fixed-key versus public-model probabilities.
3. **FEAL-4** — peel four rounds from 20 chosen plaintexts and test equivalent material on unseen ciphertexts.
4. **PRESENT** — run the full cipher, inspect its S-box bounds, and unwind a known final round key.
5. **S-box Analysis** — enumerate the DDT and compare the toy and PRESENT substitutions.
6. **Historical Impact** — place the public attack and DES design history in sequence.
7. **Why Serpent Survived** — compare design margins without turning them into immunity claims.
8. **Challenge** — write `recover(oracle) -> bytes` in Python: a differential attack that finds the toy cipher's last round key K4, measured over many fresh games.

## Challenge: find K4 with a differential attack

The last tab is a Python Challenge. Your program `recover(oracle) -> bytes` gets the toy cipher's complete codebook as 128 chosen pairs: `oracle.pairs(None)` returns 128 dicts with the integers `p1`, `p2` (plaintexts with `p1 XOR p2 = 1`), `c1` and `c2` (their ciphertexts). `oracle.info(None)` returns the input difference 0x01, the target difference 0x12, the pair count and a sentence on how the keys are chosen. Each method may be called once. The program returns exactly one byte; it wins the game if that byte is the last round key K4.

Each game draws five independent random round keys K0 to K4 (`crypto.getRandomValues` on the page, `secrets` in the kit). The Differential Trace and Live Attack tabs derive all five from one 16-bit master key, and a program could try all 65,536 master keys without any differential idea; with independent bytes there are 2^40 keys. The game keeps a key only if counting the difference 0x12 after undoing the last key XOR and S-box gives one top guess and that guess is K4. This condition does not depend on K4, so a byte chosen without looking at the pairs wins exactly 1 game in 256. The worked solution wins every game; the same program without the S-box step gives every guess the same count and stops with an error.

Download `biham-lens-python-kit.zip` from the Challenge panel, or use [`python/`](./python/). The kit needs only the Python standard library. It has the starter, the worked solution, `run_game.py` (fresh games, wins and the Wilson interval), `oracle.py` (the same game and rules as the page), a fixture made with a separate script, and its own tests.

### FEAL-4 extension

The **FEAL-4** tab encrypts 64-bit blocks with FEAL-4's published 64-bit key schedule, traces a chosen difference through its four Feistel rounds, and attacks an encryption oracle in a Web Worker. The default 6 A pairs and 4 B pairs query **20 chosen plaintexts**; an expandable table shows every plaintext pair and oracle reply. A funnel shows surviving partial keys as rounds 4, 3, 2, and 1 are peeled. Every full candidate is then tested against **64 fresh ciphertexts** that were generated after recovery. The verdict shows one fresh plaintext, its ciphertext, and decryption with an equivalent key. These 64 verification queries are separate from the 20 attack queries.

The result is **equivalent round-key and whitening material**, sufficient to decrypt unseen blocks. It is **not the 64-bit master key**: the attack never uses or inverts the key schedule. The FEAL engine is separate from the toy SPN engine because the latter ranks 256 subkeys by statistical bias, while FEAL filters a 32-bit effective round-key space by exact differences. Cipher output is cross-checked against [CrypTool 2's FEAL implementation](https://github.com/CrypToolProject/CrypTool-2/blob/main/CrypPlugins/FEAL/FEAL_Algorithms.cs). [Murphy's 1990 paper](https://doi.org/10.1007/BF00190801) describes master-key recovery with at most 20 chosen plaintexts; this panel uses a classroom round-peeling variant.

### PRESENT extension

The **PRESENT** tab runs all 31 rounds, all 32 round keys, the published S-box and bit permutation, and inverse decryption. Six acts enumerate the DDT and Walsh table, draw the 64 wires, step the register, trace encryption, distinguish observed differences from the cited five-round theorem, and recover the master key from **already known K32** plus one pair by searching all 65,536 suffixes in a cancellable Worker. The Worker receives no master key.

Theorem 1 is cited, not proved by the observed trace. Condition 4 as printed is not asserted: the computed single-bit Walsh entries include zero. Passing the design checks does not hide the master key from a holder of K32. This is a key-schedule consequence, not an attack obtaining the round key. PRESENT-128 is not implemented.

## What Can Go Wrong

Real failure modes and pitfalls in differential cryptanalysis and its defense:

- **Weak S-box selection**: DES's S-boxes were hardened against differential attacks by their IBM designers in the 1970s, under an NSA requirement that the reasoning stay classified; many S-box designs without this care exhibit high-probability differentials, allowing attacks with fewer than 500 pairs. The largest DDT entry across DES's 6→4-bit S-boxes is 16 out of 64 (a differential probability of 1/4); the toy 4-bit S-box in this demo peaks at 8 out of 16 (1/2), while the PRESENT S-box it can be swapped for peaks at 4 out of 16 (1/4), the best a 4-bit permutation can do.
- **Insufficient rounds**: Diffusion and additional active S-boxes can lower characteristic probabilities and raise data requirements; there is no universal per-round cost law. Serpent's 32 rounds were chosen for a substantial security margin, not a proof of immunity. See [the designers' proposal](https://www.cl.cam.ac.uk/archive/rja14/Papers/serpent.pdf).
- **Biased round key schedule**: If the round subkeys are derived deterministically from a master key with low entropy or poor diffusion, recovering one subkey may leak information about others, amplifying the attack. Independent-round differential estimates assume independent subkeys; this toy uses a rotating, dependent schedule, so an exact fixed-key probability may be zero or larger than the independent product when key-dependent algebraic constraints make trails impossible or reinforce them.
- **Implementation padding and oracle feedback**: If the target cipher implementation returns detailed error information (e.g., "decryption failed at S-box stage 2"), an attacker can narrow the search before the cryptanalysis step, reducing pairs needed further. Constant-time implementations resist such leakage.
- **Statistical correlation in pair collection**: If the ciphertext pairs are not collected uniformly at random (e.g., due to a biased pseudorandom number generator), the observed differential bias may be distorted, leading to incorrect key recovery or spurious high-ranking candidates.

## Real-World Usage

Systems and standards that must resist differential cryptanalysis or use concepts derived from it:

- **DES (1977)**: The IBM team that designed DES already knew differential cryptanalysis — internally, the "T attack" — and chose the S-boxes to resist it, with the NSA requiring that the criterion stay classified. Don Coppersmith, who did that S-box work, said so publicly in 1994 (*IBM Journal of Research and Development* 38(3)), four years after Biham and Shamir's independent rediscovery. Modern software implementations are still used for legacy compatibility, making them targets for differential attacks on reduced-round variants.
- **SERPENT cipher (1998)**: Co-designed by Ross Anderson, Eli Biham and Lars Knudsen, Serpent uses 32 rounds and S-boxes with a maximum DDT entry of 4 — roughly twice the rounds its designers argued were needed to put differential and linear attacks out of reach. That margin is a design argument rather than a proof of immunity, which is exactly the point: nobody can prove a cipher secure, so you buy rounds. It lost the AES competition to Rijndael but remains a reference design for differential-resistant ciphers.
- **Advanced Encryption Standard (AES / Rijndael, 2001)**: The winning AES design includes a strong S-box with minimal DDT entries (max 4) and one MixColumns layer per ordinary round and none in the final round. The wide-trail argument bounds individual trails under its assumptions; a differential sums trails, and a trail bound alone does not prove full-cipher security.
- **SPECK and SIMON (NSA, 2013)**: These lightweight block-cipher families are studied using differential cryptanalysis. Neither uses a lookup-table S-box: SPECK uses addition, rotation and XOR; SIMON uses AND, rotation and XOR. Their round functions require analysis specific to those operations.
- **NIST Post-Quantum Cryptography Standards (2022–present)**: While primarily focused on lattice and code-based systems, standardization bodies explicitly evaluate lattice-based and permutation-based candidates for resistance to known attacks including differential-like statistical analysis, extending the lessons of differential cryptanalysis to the post-quantum era.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-biham-lens
cd crypto-lab-biham-lens
npm install
npm run dev
```

## Build & Verify

Verified on this revision: **53 unit tests passed, 0 failed, 0 skipped** (`node --import tsx --test`); **15 Python-kit tests passed** (`npm test` runs both); **56 browser tests passed, 0 failed, 0 skipped, 0 flaky**, with `--retries=0`. The build also passes both publishing-command tests. The act-6 negative-claim test records Worker seconds as an annotation, not a performance gate.

```bash
npm ci
npm run typecheck
npm test
python3 -m unittest discover -s python/tests -v
npm run build
npx playwright install chromium
npm run test:a11y -- --retries=0
npm run test:challenge-mutations
node scripts/check-present-mutations.mjs
```

PRESENT uses [Bogdanov et al., CHES 2007](https://crypto.orange-labs.fr/papers/ches2007-450.pdf), §3, §4.3, §5.1, Appendix I. Published plaintext / key / ciphertext vectors:

| Plaintext | Key | Ciphertext |
|---|---|---|
| 0000000000000000 | 00000000000000000000 | 5579C1387B228445 |
| 0000000000000000 | FFFFFFFFFFFFFFFFFFFF | E72C46C0F5945049 |
| FFFFFFFFFFFFFFFF | 00000000000000000000 | A112FFC72F68417B |
| FFFFFFFFFFFFFFFF | FFFFFFFFFFFFFFFFFFFF | 3333DCD3213210D2 |

Labelled independent cross-checks (not published vectors): `0123456789ABCDEF / 00112233445566778899 → 1A6D783F0C184F4D`; `FEDCBA9876543210 / 0123456789ABCDEF0123 → CB7D344F360DE3B1`. The tests also check every permutation position, all byte-table inputs, every key-register reversal, exhaustive S-box facts, and three complete searches whose real suffixes are in the upper half. Browser tests recompute the cipher using a separate table-driven implementation, test fail-closed paths, and scan every act at desktop and 320px. Existing SPN and FEAL gates remain in place. Mutation evidence records builds, assertion kills, restored hashes and restored passing tests.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Exhibit 1 — differential trace, Exhibit 2 — live attack, S-box analysis, Challenge.** Eli Biham and Adi Shamir, “Differential Cryptanalysis of DES-like Cryptosystems,” Lecture Notes in Computer Science, 1991, pp. 2–21. [doi:10.1007/3-540-38424-3_1](https://doi.org/10.1007/3-540-38424-3_1). Exhibit 1 — differential trace: The chosen-difference construction and last-round counting show the mechanism visualized by the toy trace. Exhibit 2 — live attack: The attack construction explains why partially decrypting under each last-round guess exposes a differential bias. S-box analysis: The difference-distribution treatment supplies the counting model behind the interactive table. Challenge: The counting method for the last round key in this paper is the attack you write here, on the toy cipher.
- **Exhibit 2 — live attack, Challenge.** Anne Canteaut, Eran Lambooij, Samuel Neves, Shahram Rasoolzadeh, Yu Sasaki and Marc Stevens, “Refined Probability of Differential Characteristics Including Dependency Between Multiple Rounds,” IACR Transactions on Symmetric Cryptology, 2017, pp. 203–227. [doi:10.46586/tosc.v2017.i2.203-227](https://doi.org/10.46586/tosc.v2017.i2.203-227). Exhibit 2 — live attack: The multi-round analysis shows why a product of local probabilities need not equal the exact fixed-key behavior. Challenge: For a fixed key, the real chance of a difference path can differ from the product of the S-box chances. So the game says which keys it uses instead of promising that the count always works.
- **Exhibit 2 — live attack, Challenge.** Thomas Peyrin, Quan Quan Tan, Hongyi Zhang and Chunning Zhou, “Trail-Estimator: An Automated Verifier for Differential Trails in Block Ciphers,” IACR Transactions on Symmetric Cryptology, 2025(3), 2025, pp. 475–515. [doi:10.46586/tosc.v2025.i3.475-515](https://doi.org/10.46586/tosc.v2025.i3.475-515). Exhibit 2 — live attack: The constraint-aware verifier and per-key distributions motivate keeping the public model separate from an exact keyed trail. Challenge: Whether a difference path works can depend on the key. In the same way, the game checks the count for every key it draws.
- **Exhibit 1 — differential trace, Exhibit 2 — live attack.** Howard M. Heys, “A Tutorial on Linear and Differential Cryptanalysis,” Cryptologia, 26(3), 2002, pp. 189–221. [doi:10.1080/0161-110291890885](https://doi.org/10.1080/0161-110291890885). Exhibit 1 — differential trace: A detailed tutorial that works through differential cryptanalysis on a basic substitution-permutation network, the same kind of small cipher this trace follows. Exhibit 2 — live attack: It applies the attack to that cipher and presents experimental data, so you can set its results beside the pairs and key rankings you collect here.
- **Exhibit 2 — live attack.** Eli Biham and Adi Shamir, “Differential Cryptanalysis of the Full 16-Round DES,” in Differential Cryptanalysis of the Data Encryption Standard, Springer, 1993, pp. 79–88. [doi:10.1007/978-1-4613-9314-6_5](https://doi.org/10.1007/978-1-4613-9314-6_5). Exhibit 2 — live attack: Biham and Shamir extend differential cryptanalysis to all 16 rounds of DES, the attack behind the DES row of the table that weighs chosen plaintexts and analysis time against key search (the table links the CRYPTO ’92 paper; this is the chapter of their 1993 book).
- **Exhibit 3 — FEAL-4.** Eli Biham and Adi Shamir, “Differential Cryptanalysis of Feal and N-Hash,” Advances in Cryptology — EUROCRYPT ’91, Springer, 1991, pp. 1–16. [doi:10.1007/3-540-46416-6_1](https://doi.org/10.1007/3-540-46416-6_1). Exhibit 3 — FEAL-4: Biham and Shamir apply differential cryptanalysis to FEAL, the published cipher this panel attacks with chosen differences, and to the N-Hash hash function.
- **Exhibit 3 — FEAL-4.** Sean Murphy, “The cryptanalysis of FEAL-4 with 20 chosen plaintexts,” Journal of Cryptology, 2(3), 1990, pp. 145–154. [doi:10.1007/bf00190801](https://doi.org/10.1007/bf00190801). Exhibit 3 — FEAL-4: The paper gives the structured-plaintext FEAL-4 attack and its data and computation boundaries.
- **Exhibit 4 — PRESENT, S-box analysis.** A. Bogdanov, L. R. Knudsen, G. Leander, C. Paar, A. Poschmann, M. J. B. Robshaw, Y. Seurin and C. Vikkelsoe, “PRESENT: An Ultra-Lightweight Block Cipher,” Lecture Notes in Computer Science, 2007, pp. 450–466. [doi:10.1007/978-3-540-74735-2_31](https://doi.org/10.1007/978-3-540-74735-2_31). Exhibit 4 — PRESENT: The specification, active-S-box argument and published vectors are the anchors for the full-cipher panel. S-box analysis: The published four-bit S-box supplies the stronger comparison selected by the toggle.

<!-- END GENERATED FURTHER READING -->

The list lives in `src/reading.json`; `npm run reading:write` writes it here and into the page, and `docs/doi-verification.json` holds one bibliographic record per DOI.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Iron Serpent](https://systemslibrarian.github.io/crypto-lab-iron-serpent/)
- [Padding Oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/)
- [Collision Vault](https://systemslibrarian.github.io/crypto-lab-collision-vault/)
- [Vigenère Break](https://systemslibrarian.github.io/crypto-lab-vigenere-break/)
- [Enigma Forge](https://systemslibrarian.github.io/crypto-lab-enigma-forge/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Reduced-round ChaCha context

The live demo links [EUROCRYPT 2025 bit-puncturing research](https://eprint.iacr.org/2025/437), labels reduced-round results and paper estimates, and distinguishes them from full ChaCha20 and from the attacks these labs actually execute. No reduced-round cipher replaces normal encryption.

## Differential model and data scope

The default attacker preprocessing uses only the public S-box and permutation, with independent uniform round-input assumptions. It does not access victim-key intermediate states. The separately selected instructor-assisted mode enumerates all 256 inputs under the actual key and shows one contributing three-round trail alongside the endpoint count. Nonzero input differences give 128 distinct unordered pairs; repeated samples are counted separately from distinct data. The displayed true-key rank is instructor evaluation, not information given to preprocessing or key ranking.

Sources: Eli Biham and Adi Shamir, *Differential Cryptanalysis of the Data Encryption Standard* (1993; authors’ 7 December 2009 rendering), §§3.3–3.4, printed pp. 22–30 / supplied PDF pp. 28–36; Canteaut et al., [*Refined Probability of Differential Characteristics Including Dependency Between Multiple Rounds*](https://doi.org/10.46586/tosc.v2017.i2.203-227), journal pp. 203–213 and 223; Peyrin et al., [*Trail-Estimator: An Automated Verifier for Differential Trails in Block Ciphers*](https://doi.org/10.46586/tosc.v2025.i3.475-515). Independent-round assumptions do not hold automatically for this toy's rotating key schedule: exact fixed-key probability can be zero or greater than the independent estimate.
