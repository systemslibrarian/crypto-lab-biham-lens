import {
  createBudgetedGame,
  readBytes,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { attackLastRound } from '../crypto/attack';
import { getActiveSboxName, setSbox } from '../crypto/sbox';
import { encrypt, generateKey, type SPNKey } from '../crypto/spn';

export const INPUT_DIFFERENCE = 0x01;
export const TARGET_DIFFERENCE = 0x12;
export const PAIR_COUNT = 128;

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

function sampleTeachingKey(platform: RecoverPlatform): { key: SPNKey; pairs: PublicPair[] } {
  return withWeakSbox(() => {
    for (let attempt = 0; attempt < 65_536; attempt += 1) {
      const bytes = fresh(platform, 2);
      const key = generateKey((bytes[0]! << 8) | bytes[1]!);
      const pairs = completeCodebook(key);
      if (uniqueCorrectWinner(key, pairs)) return { key, pairs };
    }
    throw new Error('Random source did not produce a key in the declared teaching distribution.');
  });
}

/**
 * Differential last-mixing-key recovery on the lab's authoritative toy SPN.
 * The conditional key distribution is deliberate and public: it makes the
 * known complete-codebook attack exact without misreporting a generic rate.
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
            key_distribution: 'uniform 16-bit master keys conditioned on a unique correct highest-bias K4',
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
        title: won ? 'Final mixing subkey recovered' : 'Candidate subkey rejected',
        detail: won
          ? 'The returned byte exactly matches K4 for this sampled teaching-distribution key.'
          : 'The returned byte does not match the hidden final mixing subkey.',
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
