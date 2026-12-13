import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import fixture from '../../python/fixtures/spn-vectors.json' with { type: 'json' };
import {
  completeCodebook,
  createRecoverChallenge,
  INPUT_DIFFERENCE,
  PAIR_COUNT,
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

function scriptedMasters(...masters: number[]): RecoverPlatform {
  return {
    randomBytes(length) {
      assert.equal(length, 2);
      const master = masters.shift();
      if (master === undefined) throw new Error('script exhausted');
      return Uint8Array.of(master >>> 8, master & 0xff);
    },
  };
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
    for (const vector of fixture.vectors) assert.equal(encrypt(vector.plaintext, key), vector.ciphertext);
    setSbox('strong');
    createRecoverChallenge(scriptedMasters(fixture.master_key));
    assert.equal(getActiveSboxName(), 'strong');
    setSbox('weak');
  });

  it('returns all 128 distinct chosen pairs and the public conditional model', async () => {
    const game = createRecoverChallenge(scriptedMasters(fixture.master_key));
    assert.deepEqual(await game.oracles.info(null), {
      input_difference: INPUT_DIFFERENCE,
      target_difference: TARGET_DIFFERENCE,
      pair_count: PAIR_COUNT,
      key_distribution: 'uniform 16-bit master keys conditioned on a unique correct highest-bias K4',
    });
    const pairs = await game.oracles.pairs(null) as unknown as PublicPair[];
    assert.equal(pairs.length, 128);
    assert.equal(new Set(pairs.flatMap(({ p1, p2 }) => [p1, p2])).size, 256);
    assert.ok(pairs.every(({ p1, p2 }) => (p1 ^ p2) === INPUT_DIFFERENCE && p1 < p2));
    const recovered = independentRecovery(pairs);
    assert.deepEqual(recovered.leaders, [fixture.expected_k4]);
    assert.equal((await game.finish(game.parseResult(Uint8Array.of(recovered.key)))).won, true);
  });

  it('rejects a wrong byte and malformed recovery results', async () => {
    const wrong = createRecoverChallenge(scriptedMasters(fixture.master_key));
    await wrong.oracles.pairs(null);
    assert.equal((await wrong.finish(wrong.parseResult(Uint8Array.of(fixture.expected_k4 ^ 1)))).won, false);
    const malformed = createRecoverChallenge(scriptedMasters(fixture.master_key));
    assert.throws(() => malformed.parseResult('98'), /byte array/);
    assert.throws(() => malformed.parseResult(new Uint8Array(2)), /exactly 1 bytes/);
  });

  it('rejects ineligible keys until it samples from the declared distribution', async () => {
    setSbox('weak');
    const eligible = generateKey(fixture.master_key);
    const wrongLeader = generateKey(0);
    const tiedLeader = generateKey(20);
    assert.equal(uniqueCorrectWinner(eligible, completeCodebook(eligible)), true);
    assert.equal(uniqueCorrectWinner(wrongLeader, completeCodebook(wrongLeader)), false);
    assert.equal(uniqueCorrectWinner(tiedLeader, completeCodebook(tiedLeader)), false);
    const game = createRecoverChallenge(scriptedMasters(0, 20, fixture.master_key));
    const pairs = await game.oracles.pairs(null) as unknown as PublicPair[];
    assert.deepEqual(independentRecovery(pairs).leaders, [fixture.expected_k4]);
    assert.equal((await game.finish(game.parseResult(Uint8Array.of(fixture.expected_k4)))).won, true);
  });

  it('fails closed on invalid or repeated oracle calls', async () => {
    const invalid = createRecoverChallenge(scriptedMasters(fixture.master_key));
    await assert.rejects(invalid.oracles.pairs(1), /Call pairs\(None\)/);
    await assert.rejects(invalid.oracles.info(null), /game has ended/);
    const invalidInfo = createRecoverChallenge(scriptedMasters(fixture.master_key));
    await assert.rejects(invalidInfo.oracles.info(1), /Call info\(None\)/);
    await assert.rejects(invalidInfo.oracles.pairs(null), /game has ended/);
    const repeated = createRecoverChallenge(scriptedMasters(fixture.master_key));
    await repeated.oracles.pairs(null);
    await assert.rejects(repeated.oracles.pairs(null), /Over budget/);
  });
});
