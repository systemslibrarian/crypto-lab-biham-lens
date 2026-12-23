import {
  createBudgetedGame,
  readBytes,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { attackLastRound } from '../crypto/attack';
import { getActiveSboxName, setSbox } from '../crypto/sbox';
import { encrypt, type SPNKey } from '../crypto/spn';

export const INPUT_DIFFERENCE = 0x01;
export const TARGET_DIFFERENCE = 0x12;
export const PAIR_COUNT = 128;
/** K0, K1, K2, K3 and K4: one random byte each, drawn independently. */
export const ROUND_KEY_COUNT = 5;
export const KEY_DISTRIBUTION =
  'five independent random round-key bytes K0 to K4, kept only if the 0x12 count over all 128 pairs has one top guess and it is K4';

export interface RecoverPlatform {
  randomBytes(length: number): Uint8Array;
}

const webPlatform: RecoverPlatform = {
  randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),
};

export interface PublicPair {
  readonly p1: number;
  readonly p2: number;
  readonly c1: number;
  readonly c2: number;
}

function fresh(platform: RecoverPlatform, length: number): Uint8Array {
  const value = platform.randomBytes(length);
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new Error('Random source returned an invalid byte string.');
  }
  return value.slice();
}

function withWeakSbox<T>(work: () => T): T {
  const previous = getActiveSboxName();
  setSbox('weak');
  try {
    return work();
  } finally {
    setSbox(previous);
  }
}

export function completeCodebook(key: SPNKey): PublicPair[] {
  return Array.from({ length: PAIR_COUNT }, (_, index) => {
    const p1 = index * 2;
    const p2 = p1 ^ INPUT_DIFFERENCE;
    return { p1, p2, c1: encrypt(p1, key), c2: encrypt(p2, key) };
  });
}

export function uniqueCorrectWinner(key: SPNKey, pairs: readonly PublicPair[]): boolean {
  const ranked = attackLastRound(pairs, TARGET_DIFFERENCE);
  const highest = ranked[0]?.biasCount;
  if (highest === undefined) return false;
  const leaders = ranked.filter((candidate) => candidate.biasCount === highest);
  return leaders.length === 1 && leaders[0]?.candidateKey === key.subkeys[4];
}

/**
 * The lab's exhibits derive all five round keys from a 16-bit master key. A
 * program could try all 65,536 master keys against the codebook in well under
 * a second, without any differential idea. The game therefore draws the five
 * round keys independently (2^40 keys); encrypt() uses only `subkeys`.
 */
export function independentKey(roundKeys: Uint8Array): SPNKey {
  if (roundKeys.length !== ROUND_KEY_COUNT) throw new Error(`Expected ${ROUND_KEY_COUNT} round keys.`);
  return { masterKey: Number.NaN, subkeys: Array.from(roundKeys) };
}

function sampleTeachingKey(platform: RecoverPlatform): { key: SPNKey; pairs: PublicPair[] } {
  return withWeakSbox(() => {
    for (let attempt = 0; attempt < 65_536; attempt += 1) {
      const key = independentKey(fresh(platform, ROUND_KEY_COUNT));
      const pairs = completeCodebook(key);
      if (uniqueCorrectWinner(key, pairs)) return { key, pairs };
    }
    throw new Error('Random source did not produce a key in the declared teaching distribution.');
  });
}

/**
 * Differential recovery of the last round key K4 on the lab's toy SPN.
 * The game keeps only keys whose 0x12 count has one top guess equal to K4.
 * This condition depends on K0 to K3 only, so K4 stays uniform: an answer
 * that ignores the pairs wins with probability exactly 1/256.
 */
export function createRecoverChallenge(platform: RecoverPlatform = webPlatform): StudentGame<Uint8Array> {
  const { key, pairs } = sampleTeachingKey(platform);
  const expected = key.subkeys[4]!;

  return createBudgetedGame({
    budget: 1,
    publicLimit: 1,
    methods: {
      info: {
        counted: false,
        run(argument) {
          if (argument !== null) throw new TypeError('Call info(None).');
          return {
            input_difference: INPUT_DIFFERENCE,
            target_difference: TARGET_DIFFERENCE,
            pair_count: PAIR_COUNT,
            key_distribution: KEY_DISTRIBUTION,
          };
        },
      },
      pairs: {
        counted: true,
        run(argument): WireValue {
          if (argument !== null) throw new TypeError('Call pairs(None).');
          return pairs.map(({ p1, p2, c1, c2 }) => ({ p1, p2, c1, c2 }));
        },
      },
    },
    parseResult(raw) {
      return readBytes(raw, 'recover(oracle)', { exact: 1 });
    },
    judge(candidate) {
      const won = candidate[0] === expected;
      return {
        won,
        title: won ? 'K4 recovered' : 'Wrong K4',
        detail: won
          ? 'Your byte is the last round key K4 of this game.'
          : 'Your byte is not the last round key K4 of this game.',
        record: {
          pairs: PAIR_COUNT,
          input_difference: INPUT_DIFFERENCE,
          target_difference: TARGET_DIFFERENCE,
          exact_match: won,
        },
      };
    },
  });
}
