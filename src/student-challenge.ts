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
  label: 'Find K4 from all 128 chosen pairs',
  description: 'Return the last round key K4 (one byte) of a fresh toy cipher. You get all 128 plaintext pairs with difference 0x01 and their ciphertexts.',
  inputHint:
    'Each game draws five new random round keys K0 to K4. It keeps them only if counting the difference 0x12 over all 128 pairs gives one top guess and that guess is K4.',
  apiHint:
    'def recover(oracle) returns exactly one byte, for example bytes([k4]). Call info(None) once and pairs(None) once.',
  metric: {
    kind: 'recovery',
    explanation:
      'Success rate: the share of games in which your byte is K4. The Wilson interval shows how far this rate can move by chance with this number of games. A byte chosen without looking at the pairs is right in 1 game out of 256.',
  },
  card: withReading('challenge', {
    construction:
      'The lab’s toy cipher: 8-bit blocks, four rounds with the weak S-box, then a last key XOR with K4. In the Differential Trace and Live Attack tabs, one 16-bit master key gives all five round keys, so a program could simply try all 65,536 master keys. Here the five round keys are independent random bytes (2⁴⁰ keys), far too many to try one by one. A meet-in-the-middle program also wins here, without counting any differences: it encrypts two rounds forward for every choice of K0 and K1, undoes two rounds for every choice of K4 and K3, and looks for two halves that differ by the same byte, K2, for every plaintext. The differential attack that this lab teaches is the one in Game below.',
    game: 'For each of the 256 guesses of K4, undo the key XOR and the S-box on both ciphertexts of every pair. Count the pairs whose two results differ by 0x12. Return the guess with the highest count.',
    budget: 'info(None) once and pairs(None) once. pairs returns all 128 pairs, so every one-byte plaintext appears exactly once.',
    predict: 'Before you run: how many of 10 games will the worked program win? How often would a byte chosen without looking at the pairs win?',
  }),
  starter: 'async function attack(_oracle) { return new Uint8Array([0]); }',
  python: {
    starter,
    apiHint:
      'def recover(oracle) -> bytes: return exactly one byte, for example bytes([k4]). oracle.info(None) returns a dict with input_difference (1), target_difference (18, that is 0x12), pair_count (128) and key_distribution. oracle.pairs(None) returns a list of 128 dicts with the integers p1, p2, c1 and c2. Call each method once.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array([0]); }',
    pythonSource: solution,
    title: 'Count the difference 0x12 for every guess of K4',
    prediction: 'The worked program wins every game (10 of 10).',
    explanation:
      'The last round ends with c = S(x) XOR K4. With the right guess, undoing the XOR and the S-box gives back x, the value just before the last S-box. In some pairs, the two x values differ by 0x12, because the S-box passes some differences on more often than others. With a wrong guess, 0x12 appears only by chance. The game keeps only keys for which the right K4 has the one highest count, so the worked program wins every game. With other keys, the top guess can be wrong or shared. The S-box Analysis tab shows a stronger S-box (from PRESENT) whose largest DDT entry is 4 instead of 8, so each step of such a path happens less often.',
  },
  createGame: () => createRecoverChallenge(),
};

export function mountBihamChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a differential attack in Python that finds K4, the last round key of the toy cipher.',
    intro:
      'In each game, you get all 256 one-byte plaintexts as 128 pairs that differ by 0x01, with their ciphertexts. Your program tries all 256 guesses of K4. For each guess, it undoes the last key XOR and the last S-box on both ciphertexts and counts the pairs whose two results differ by 0x12. In this game, the right K4 always has the highest count. Play many fresh games to measure how often your program is right.',
    rules:
      'Each game draws five new random round keys with the browser’s secure random generator. It keeps them only if the count of 0x12 has one top guess and that guess is K4. Otherwise it draws again. You win a game only if you return exactly one byte and it is K4. A second call to a method, a wrong argument, a wrong return type, an exception or a timeout ends the game as an error, never as a win. The result is about this toy cipher and these keys only.',
    runtimeHint:
      'Every game starts with a fresh copy of your program. Python runs in a separate worker with a time limit. After a timeout, the next run starts clean.',
    traceHint:
      'The game record shows only what your program received: the info and the 128 pairs. It never shows the round keys.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Read input_difference and target_difference from info(None).',
        'For each of the 256 guesses of K4, undo the key XOR and the S-box on c1 and c2.',
        'Count the pairs whose two results differ by target_difference. Keep the guess with the highest count.',
        'Run 10 games. Compare your success rate with 1 in 256, the rate of a byte chosen without the pairs.',
      ],
      handIn:
        'Your Python program, your prediction, the number of wins with its Wilson interval, and one sentence on why the game keeps only keys whose top guess is K4.',
    },
    defaultTrials: 10,
    maxTrials: 100,
    pythonKit: { href: 'biham-lens-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'biham-lens-recovery-experiment.json',
  });
}

