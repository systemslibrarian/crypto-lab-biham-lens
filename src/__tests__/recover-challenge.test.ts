import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import fixture from '../../python/fixtures/spn-vectors.json' with { type: 'json' };
import {
  completeCodebook,
  createRecoverChallenge,
  independentKey,
  INPUT_DIFFERENCE,
  KEY_DISTRIBUTION,
  PAIR_COUNT,
  ROUND_KEY_COUNT,
  TARGET_DIFFERENCE,
  uniqueCorrectWinner,
  type PublicPair,
  type RecoverPlatform,
} from '../challenge/recover-challenge';
import { getActiveSboxName, setSbox } from '../crypto/sbox';
import { encrypt, generateKey } from '../crypto/spn';

const WEAK_SBOX = [0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7];
const INVERSE = WEAK_SBOX.reduce<number[]>((out, value, index) => { out[value] = index; return out; }, []);
const invertByte = (value: number): number => (INVERSE[value >>> 4]! << 4) | INVERSE[value & 15]!;

function scriptedRoundKeys(...keys: number[][]): RecoverPlatform {
  return {
    randomBytes(length) {
      assert.equal(length, ROUND_KEY_COUNT);
      const next = keys.shift();
      if (next === undefined) throw new Error('script exhausted');
      return Uint8Array.from(next);
    },
  };
}

/** The round keys of the lab's 16-bit master-key schedule, as five scripted bytes. */
const scheduleOf = (master: number): number[] => generateKey(master).subkeys;
const FIXTURE_KEYS = fixture.round_keys_of_master_key;
const INDEPENDENT = fixture.independent_game;

/** A program with no differential idea: try all 65,536 master keys of the lab's schedule. */
function searchSixteenBitMasters(pairs: readonly PublicPair[]): number[] {
  const found: number[] = [];
  for (let master = 0; master < 0x10000; master += 1) {
    const key = generateKey(master);
    if (pairs.every(({ p1, p2, c1, c2 }) => encrypt(p1, key) === c1 && encrypt(p2, key) === c2)) found.push(master);
  }
  return found;
}

function independentRecovery(pairs: readonly PublicPair[]): { key: number; leaders: number[]; score: number } {
  const scored = Array.from({ length: 256 }, (_, key) => ({
    key,
    score: pairs.filter(({ c1, c2 }) => (invertByte(c1 ^ key) ^ invertByte(c2 ^ key)) === TARGET_DIFFERENCE).length,
  }));
  const score = Math.max(...scored.map((entry) => entry.score));
  const leaders = scored.filter((entry) => entry.score === score).map((entry) => entry.key);
  return { key: leaders[0]!, leaders, score };
}

describe('Biham Lens recovery challenger', () => {
  it('reproduces the independent fixture and restores the page S-box', () => {
    setSbox('weak');
    const key = generateKey(fixture.master_key);
    assert.deepEqual(key.subkeys, FIXTURE_KEYS);
    for (const vector of fixture.vectors) assert.equal(encrypt(vector.plaintext, key), vector.ciphertext);
    const independent = independentKey(Uint8Array.from(INDEPENDENT.round_keys));
    for (const vector of INDEPENDENT.vectors) assert.equal(encrypt(vector.plaintext, independent), vector.ciphertext);
    setSbox('strong');
    createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    assert.equal(getActiveSboxName(), 'strong');
    setSbox('weak');
  });

  it('returns all 128 distinct chosen pairs and the public conditional model', async () => {
    const game = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    assert.deepEqual(await game.oracles.info(null), {
      input_difference: INPUT_DIFFERENCE,
      target_difference: TARGET_DIFFERENCE,
      pair_count: PAIR_COUNT,
      key_distribution: KEY_DISTRIBUTION,
    });
    assert.match(KEY_DISTRIBUTION, /five independent random round-key bytes/);
    const pairs = await game.oracles.pairs(null) as unknown as PublicPair[];
    assert.equal(pairs.length, 128);
    assert.equal(new Set(pairs.flatMap(({ p1, p2 }) => [p1, p2])).size, 256);
    assert.ok(pairs.every(({ p1, p2 }) => (p1 ^ p2) === INPUT_DIFFERENCE && p1 < p2));
    const recovered = independentRecovery(pairs);
    assert.deepEqual(recovered.leaders, [fixture.expected_k4]);
    assert.equal((await game.finish(game.parseResult(Uint8Array.of(recovered.key)))).won, true);
  });

  it('rejects a wrong byte and malformed recovery results', async () => {
    const wrong = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    await wrong.oracles.pairs(null);
    const lost = await wrong.finish(wrong.parseResult(Uint8Array.of(fixture.expected_k4 ^ 1)));
    assert.equal(lost.won, false);
    assert.equal(lost.title, 'Wrong K4');
    assert.equal(lost.detail, 'Your byte is not the last round key K4 of this game.');
    const right = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    // A Python list of numbers arrives as an array; the page reads it as bytes, and so does the kit.
    const won = await right.finish(right.parseResult([fixture.expected_k4]));
    assert.equal(won.won, true);
    assert.equal(won.title, 'K4 recovered');
    assert.equal(won.detail, 'Your byte is the last round key K4 of this game.');
    const malformed = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    assert.throws(() => malformed.parseResult('98'), /byte array/);
    assert.throws(() => malformed.parseResult(new Uint8Array(2)), /exactly 1 bytes/);
    assert.throws(() => malformed.parseResult(new Uint8Array(0)), /exactly 1 bytes/);
    assert.throws(() => malformed.parseResult([true]), /not a whole number/);
    assert.throws(() => malformed.parseResult([256]), /not a whole number/);
  });

  it('rejects ineligible keys until it samples from the declared distribution', async () => {
    setSbox('weak');
    const eligible = generateKey(fixture.master_key);
    const wrongLeader = generateKey(0);
    const tiedLeader = generateKey(20);
    assert.equal(uniqueCorrectWinner(eligible, completeCodebook(eligible)), true);
    assert.equal(uniqueCorrectWinner(wrongLeader, completeCodebook(wrongLeader)), false);
    assert.equal(uniqueCorrectWinner(tiedLeader, completeCodebook(tiedLeader)), false);
    const game = createRecoverChallenge(scriptedRoundKeys(scheduleOf(0), scheduleOf(20), FIXTURE_KEYS));
    const pairs = await game.oracles.pairs(null) as unknown as PublicPair[];
    assert.deepEqual(independentRecovery(pairs).leaders, [fixture.expected_k4]);
    assert.equal((await game.finish(game.parseResult(Uint8Array.of(fixture.expected_k4)))).won, true);
  });

  it('uses the five random bytes as independent round keys K0 to K4', async () => {
    const game = createRecoverChallenge(scriptedRoundKeys(INDEPENDENT.round_keys));
    const pairs = await game.oracles.pairs(null) as unknown as PublicPair[];
    const codebook = new Map(pairs.flatMap(({ p1, p2, c1, c2 }) => [[p1, c1], [p2, c2]] as const));
    for (const vector of INDEPENDENT.vectors) assert.equal(codebook.get(vector.plaintext), vector.ciphertext);
    const recovered = independentRecovery(pairs);
    assert.deepEqual(recovered.leaders, [INDEPENDENT.expected_k4]);
    assert.equal(recovered.score, INDEPENDENT.top_count);
    assert.equal((await game.finish(game.parseResult(Uint8Array.of(INDEPENDENT.expected_k4)))).won, true);
    const first = createRecoverChallenge(scriptedRoundKeys(INDEPENDENT.round_keys));
    assert.notEqual(INDEPENDENT.round_keys[0], INDEPENDENT.expected_k4);
    assert.equal((await first.finish(first.parseResult(Uint8Array.of(INDEPENDENT.round_keys[0]!)))).won, false);
  });

  it('a search over all 16-bit master keys finds no key for a fresh game', async () => {
    for (let round = 0; round < 3; round += 1) {
      const game = createRecoverChallenge();
      const pairs = await game.oracles.pairs(null) as unknown as PublicPair[];
      // A random choice of five round keys is a 16-bit schedule with probability 2^-24.
      assert.deepEqual(searchSixteenBitMasters(pairs), []);
    }
    // The same search finds the key at once when the keys do come from the schedule.
    const scheduled = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    assert.deepEqual(searchSixteenBitMasters(await scheduled.oracles.pairs(null) as unknown as PublicPair[]), [fixture.master_key]);
  });

  it('draws fresh round keys for every game', async () => {
    const codebooks = new Set<string>();
    for (let round = 0; round < 3; round += 1) {
      const game = createRecoverChallenge();
      codebooks.add(JSON.stringify(await game.oracles.pairs(null)));
    }
    assert.equal(codebooks.size, 3);
  });

  it('keeps K4 uniform: the condition on keys does not depend on K4', () => {
    setSbox('weak');
    const verdicts = new Set<boolean>();
    for (let k4 = 0; k4 < 256; k4 += 1) {
      const key = independentKey(Uint8Array.of(...INDEPENDENT.round_keys.slice(0, 4), k4));
      verdicts.add(uniqueCorrectWinner(key, completeCodebook(key)));
    }
    assert.deepEqual([...verdicts], [true]);
    const ineligible = new Set<boolean>();
    for (let k4 = 0; k4 < 256; k4 += 1) {
      const key = independentKey(Uint8Array.of(...scheduleOf(0).slice(0, 4), k4));
      ineligible.add(uniqueCorrectWinner(key, completeCodebook(key)));
    }
    assert.deepEqual([...ineligible], [false]);
  });

  it('fails closed on invalid or repeated oracle calls', async () => {
    const invalid = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    await assert.rejects(invalid.oracles.pairs(1), /Call pairs\(None\)/);
    await assert.rejects(invalid.oracles.info(null), /game has ended/);
    const invalidInfo = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    await assert.rejects(invalidInfo.oracles.info(1), /Call info\(None\)/);
    await assert.rejects(invalidInfo.oracles.pairs(null), /game has ended/);
    const repeated = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    await repeated.oracles.pairs(null);
    await assert.rejects(repeated.oracles.pairs(null), /Over budget/);
    const twice = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    await twice.oracles.info(null);
    await assert.rejects(twice.oracles.info(null), /at most 1 calls/);
    await assert.rejects(twice.oracles.pairs(null), /game has ended/);
    const noArgument = createRecoverChallenge(scriptedRoundKeys(FIXTURE_KEYS));
    await assert.rejects(noArgument.oracles.info([]), /Call info\(None\)/);
  });
});
