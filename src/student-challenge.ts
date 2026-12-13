import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/recover.py?raw';
import solution from '../python/solutions/differential_recover.py?raw';
import { createRecoverChallenge } from './challenge/recover-challenge';
import { withReading } from './reading';

export const PYTHON_STARTER = starter;
export const PYTHON_DIFFERENTIAL_RECOVERY = solution;

const exercise: StudentExercise<Uint8Array> = {
  id: 'spn-k4-recovery',
  label: 'Complete-codebook K4 recovery',
  description: 'Recover the fresh toy cipher’s exact one-byte final mixing subkey from its complete chosen-pair codebook.',
  inputHint:
    'Every trial samples a fresh 16-bit master key uniformly from the public teaching subset where the stated differential has one unique, correct highest-bias K4 candidate over all 128 distinct pairs.',
  apiHint:
    'def recover(oracle) returns exactly one raw byte. info(None) returns the two public differences, pair count and distribution. pairs(None) may be called once and returns records with p1, p2, c1 and c2 integers.',
  metric: {
    kind: 'recovery',
    explanation:
      'Recovery success is the fraction of fresh conditional-distribution trials whose returned byte exactly equals K4. The Wilson interval describes sampling variation; a uniformly random byte succeeds with probability 2⁻⁸.',
  },
  card: withReading('challenge', {
    construction: 'Four-round eight-bit toy SPN with the lab’s weak S-box and rotating 16-bit key schedule',
    game: 'Partially invert the final S-box under every K4 guess and return the unique highest-bias byte.',
    budget: 'One public info call and one complete-codebook pairs call containing 128 distinct unordered chosen pairs.',
    predict: 'The worked program recovers every key sampled from the declared teaching subset; a random byte wins one time in 256 on average.',
  }),
  starter: 'async function attack(_oracle) { return new Uint8Array([0]); }',
  python: {
    starter,
    apiHint:
      'def recover(oracle) -> bytes returns exactly one byte. info(None) returns input_difference, target_difference, pair_count and key_distribution. pairs(None) returns all 128 records and may be called once.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array([0]); }',
    pythonSource: solution,
    title: 'Count the target after partially inverting each K4 guess',
    prediction: 'Exact recovery under the explicitly conditioned teaching distribution.',
    explanation:
      'For each possible byte, undo the final key XOR and S-box on both ciphertexts, then count how often their difference matches the public target. The game samples only keys for which the correct byte is the unique leader over the complete codebook. That condition makes this classroom experiment exact; it is not a generic success-rate claim for uniformly sampled keys.',
  },
  createGame: () => createRecoverChallenge(),
};

export function mountBihamChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a differential attack in Python and measure exact recovery of the toy cipher’s final mixing subkey.',
    intro:
      'A chosen difference creates a small but repeatable bias before the last round. Your program receives the complete toy codebook, tries every final-byte candidate, and returns the one that makes the target difference appear most often. Repeating the game with fresh eligible keys shows the last-round counting mechanism while keeping its teaching assumptions visible.',
    rules:
      'Every trial samples a fresh 16-bit master key uniformly from the public conditional teaching distribution. The toy weak S-box and complete set of 128 distinct pairs are fixed; only an exact one-byte K4 match wins. Invalid calls, a wrong return type, an exception or a timeout fail closed. This result applies only to the declared toy distribution and does not establish a generic differential-attack success rate.',
    runtimeHint:
      'Every trial receives a fresh Python namespace and game. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript contains only the public model and codebook. It never exports the sampled master key or hidden K4.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Read the public input and target differences.',
        'Partially invert both ciphertexts under each one-byte K4 guess.',
        'Count target matches and require one unique leader.',
        'Compare exact recoveries with the one-in-256 random-byte baseline.',
      ],
      handIn:
        'Submit your Python program, prediction, completed run identifier, successes and Wilson interval, plus one sentence explaining the conditional key distribution.',
    },
    defaultTrials: 10,
    maxTrials: 100,
    pythonKit: { href: 'biham-lens-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'biham-lens-recovery-experiment.json',
  });
}

