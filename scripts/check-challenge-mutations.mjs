/** Tier A Challenge mutations. Every mutant builds, changes the production
 * artifact, fails its named owner, and is restored in an isolated copy. */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'biham-lens-challenge-mutations-'));
const sourceFile = 'src/challenge/recover-challenge.ts';
const testFile = 'src/__tests__/recover-challenge.test.ts';
const original = readFileSync(join(root, sourceFile), 'utf8');

const owners = {
  'wrong K4 accepted': 'rejects a wrong byte and malformed recovery results',
  'every one-byte result accepted': 'rejects a wrong byte and malformed recovery results',
  'wrong unique leader enters the teaching distribution': 'rejects ineligible keys until it samples from the declared distribution',
  'tie containing K4 enters the teaching distribution': 'rejects ineligible keys until it samples from the declared distribution',
  'conditioning removed': 'rejects ineligible keys until it samples from the declared distribution',
  'chosen difference changed': 'returns all 128 distinct chosen pairs and the public conditional model',
  'last chosen pair omitted': 'returns all 128 distinct chosen pairs and the public conditional model',
  'ranking target changed': 'rejects ineligible keys until it samples from the declared distribution',
  'second codebook call permitted': 'fails closed on invalid or repeated oracle calls',
  'two-byte recovery accepted': 'rejects a wrong byte and malformed recovery results',
  'hidden K4 leaked by info': 'returns all 128 distinct chosen pairs and the public conditional model',
  'page S-box not restored': 'reproduces the independent fixture and restores the page S-box',
  'pairs argument ignored': 'fails closed on invalid or repeated oracle calls',
  'info argument ignored': 'fails closed on invalid or repeated oracle calls',
  'second info call permitted': 'fails closed on invalid or repeated oracle calls',
  'round keys follow the 16-bit master-key schedule': 'a search over all 16-bit master keys finds no key for a fresh game',
  'round keys used in the wrong order': 'uses the five random bytes as independent round keys K0 to K4',
  'same round keys in every game': 'draws fresh round keys for every game',
};

const mutations = [
  ['wrong K4 accepted', 'const won = candidate[0] === expected;', 'const won = candidate[0] !== expected;'],
  ['every one-byte result accepted', 'const won = candidate[0] === expected;', 'const won = candidate.length === 1 && expected >= 0;'],
  ['wrong unique leader enters the teaching distribution', 'return leaders.length === 1 && leaders[0]?.candidateKey === key.subkeys[4];', 'void key;\n  return leaders.length === 1;'],
  ['tie containing K4 enters the teaching distribution', 'return leaders.length === 1 && leaders[0]?.candidateKey === key.subkeys[4];', 'return leaders.some((candidate) => candidate.candidateKey === key.subkeys[4]);'],
  ['conditioning removed', 'if (uniqueCorrectWinner(key, pairs)) return { key, pairs };', 'if (pairs.length === PAIR_COUNT) return { key, pairs };'],
  ['chosen difference changed', 'const p2 = p1 ^ INPUT_DIFFERENCE;', 'const p2 = p1 ^ 0x02;'],
  ['last chosen pair omitted', 'Array.from({ length: PAIR_COUNT },', 'Array.from({ length: PAIR_COUNT - 1 },'],
  ['ranking target changed', 'attackLastRound(pairs, TARGET_DIFFERENCE);', 'attackLastRound(pairs, TARGET_DIFFERENCE ^ 1);'],
  ['second codebook call permitted', 'budget: 1,', 'budget: 2,'],
  ['two-byte recovery accepted', "readBytes(raw, 'recover(oracle)', { exact: 1 });", "readBytes(raw, 'recover(oracle)', { min: 1, max: 2 });"],
  ['hidden K4 leaked by info', 'key_distribution: KEY_DISTRIBUTION,', 'hidden_k4: expected,\n            key_distribution: KEY_DISTRIBUTION,'],
  ['page S-box not restored', 'setSbox(previous);', "void previous;\n    setSbox('weak');"],
  ['pairs argument ignored', "if (argument !== null) throw new TypeError('Call pairs(None).');", "if (typeof argument === 'symbol') throw new TypeError('Call pairs(None).');"],
  ['info argument ignored', "if (argument !== null) throw new TypeError('Call info(None).');", "if (typeof argument === 'symbol') throw new TypeError('Call info(None).');"],
  ['second info call permitted', 'publicLimit: 1,', 'publicLimit: 2,'],
  ['round keys follow the 16-bit master-key schedule', 'return { masterKey: Number.NaN, subkeys: Array.from(roundKeys) };', 'const master = (roundKeys[0]! << 8) | roundKeys[1]!;\n  return { masterKey: master, subkeys: [0, 4, 8, 12, 16].map((shift) => ((master << shift) | (master >>> (16 - shift))) & 0xff) };'],
  ['round keys used in the wrong order', 'return { masterKey: Number.NaN, subkeys: Array.from(roundKeys) };', 'return { masterKey: Number.NaN, subkeys: Array.from(roundKeys).reverse() };'],
  ['same round keys in every game', 'randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),', 'randomBytes: (length) => Uint8Array.from([194, 252, 240, 121, 164].slice(0, length)),'],
];

function run(command, args) {
  return spawnSync(command, args, { cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 32 * 1024 * 1024 });
}

function requirePass(command, args, label) {
  const result = run(command, args);
  if (result.error || result.status !== 0) throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  return result;
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(relative(dist, file));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed');
  return artifactHash();
};
const test = () => run(process.execPath, ['--import', 'tsx', '--test', testFile]);
const restore = () => writeFileSync(join(temporary, sourceFile), original);
const skipped = new Set(['.git', 'node_modules', 'dist', 'test-results', 'playwright-report', 'mutation-logs']);
const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: false,
  baselineArtifactSha256: '',
  sourceSha256: createHash('sha256').update(original).digest('hex'),
  mutations: [],
  restored: false,
  restoredArtifactSha256: '',
  allKilled: false,
};

try {
  cpSync(root, temporary, { recursive: true, filter: (path) => !skipped.has(relative(root, path).split(/[\\/]/)[0]) });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  const baselineTest = test();
  if (baselineTest.status !== 0) throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`);
  evidence.baselinePassed = true;
  evidence.baselineArtifactSha256 = build();
  for (const [name, before, after] of mutations) {
    restore();
    const current = readFileSync(join(temporary, sourceFile), 'utf8');
    if (current.split(before).length !== 2) throw new Error(`${name}: mutation anchor must occur exactly once`);
    writeFileSync(join(temporary, sourceFile), current.replace(before, after));
    const mutantArtifactSha256 = build();
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) throw new Error(`${name}: production artifact did not change`);
    const result = test();
    const output = (result.stdout + result.stderr).replace(/\x1b\[[0-9;]*m/g, '');
    const owner = owners[name];
    if (result.status === 0 || !output.includes(owner) || !/AssertionError|Missing expected rejection/.test(output)) {
      throw new Error(`${name}: named owner did not kill the mutant\n${output}`);
    }
    evidence.mutations.push({ name, owner, mutantArtifactSha256, killed: true });
    console.log(`KILLED: ${name} (${owner}).`);
  }
  restore();
  const restoredTest = test();
  evidence.restoredArtifactSha256 = build();
  evidence.restored = restoredTest.status === 0
    && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
    && readFileSync(join(temporary, sourceFile), 'utf8') === original
    && readFileSync(join(root, sourceFile), 'utf8') === original;
  if (!evidence.restored) throw new Error('restoration did not return the exact source, artifact and passing test');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} Challenge mutations were killed; exact artifact and focused tests restored.`);
  writeFileSync(join(root, 'mutation-evidence-challenge.json'), JSON.stringify(evidence, null, 2) + '\n');
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
