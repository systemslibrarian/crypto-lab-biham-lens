import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the catalog copies before these notes were
 * written. DOI metadata was verified with Crossref on 13 December 2026. */
export const READING_DATA = {
  papers: {
    biham: {
      doi: '10.1007/3-540-38424-3_1',
      cite: 'Eli Biham and Adi Shamir, “Differential Cryptanalysis of DES-like Cryptosystems,” Lecture Notes in Computer Science, 1991, pp. 2–21',
      short: 'Biham and Shamir (1991)',
      library: 'CL13906',
      checkedUtc: '2026-12-13',
    },
    dependency: {
      doi: '10.46586/tosc.v2017.i2.203-227',
      cite: 'Anne Canteaut, Eran Lambooij, Samuel Neves, Shahram Rasoolzadeh, Yu Sasaki and Marc Stevens, “Refined Probability of Differential Characteristics Including Dependency Between Multiple Rounds,” IACR Transactions on Symmetric Cryptology, 2017, pp. 203–227',
      short: 'Canteaut et al. (2017)',
      library: 'CL2229',
      checkedUtc: '2026-12-13',
    },
    estimator: {
      doi: '10.46586/tosc.v2025.i3.475-515',
      cite: 'Thomas Peyrin, Quan Quan Tan, Hongyi Zhang and Chunning Zhou, “Trail-Estimator: An Automated Verifier for Differential Trails in Block Ciphers,” IACR Transactions on Symmetric Cryptology, 2025(3), 2025, pp. 475–515',
      short: 'Peyrin et al. (2025)',
      library: 'CL1431',
      checkedUtc: '2026-12-13',
    },
    feal: {
      doi: '10.1007/bf00190801',
      cite: 'Sean Murphy, “The cryptanalysis of FEAL-4 with 20 chosen plaintexts,” Journal of Cryptology, 2(3), 1990, pp. 145–154',
      short: 'Murphy (1990)',
      library: 'CL17474',
      checkedUtc: '2026-12-13',
    },
    present: {
      doi: '10.1007/978-3-540-74735-2_31',
      cite: 'A. Bogdanov, L. R. Knudsen, G. Leander, C. Paar, A. Poschmann, M. J. B. Robshaw, Y. Seurin and C. Vikkelsoe, “PRESENT: An Ultra-Lightweight Block Cipher,” Lecture Notes in Computer Science, 2007, pp. 450–466',
      short: 'Bogdanov et al. (2007)',
      library: 'CL14174',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    trace: [
      { paper: 'biham', why: 'The chosen-difference construction and last-round counting show the mechanism visualized by the toy trace.' },
    ],
    attack: [
      { paper: 'biham', why: 'The attack construction explains why partially decrypting under each last-round guess exposes a differential bias.' },
      { paper: 'dependency', why: 'The multi-round analysis shows why a product of local probabilities need not equal the exact fixed-key behavior.' },
      { paper: 'estimator', why: 'The constraint-aware verifier and per-key distributions motivate keeping the public model separate from an exact keyed trail.' },
    ],
    feal: [
      { paper: 'feal', why: 'The paper gives the structured-plaintext FEAL-4 attack and its data and computation boundaries.' },
    ],
    present: [
      { paper: 'present', why: 'The specification, active-S-box argument and published vectors are the anchors for the full-cipher panel.' },
    ],
    sbox: [
      { paper: 'biham', why: 'The difference-distribution treatment supplies the counting model behind the interactive table.' },
      { paper: 'present', why: 'The published four-bit S-box supplies the stronger comparison selected by the toggle.' },
    ],
    challenge: [
      { paper: 'biham', why: 'The counting method for the last round key in this paper is the attack you write here, on the toy cipher.' },
      { paper: 'dependency', why: 'For a fixed key, the real chance of a difference path can differ from the product of the S-box chances. So the game says which keys it uses instead of promising that the count always works.' },
      { paper: 'estimator', why: 'Whether a difference path works can depend on the key. In the same way, the game checks the count for every key it draws.' },
    ],
  },
  labels: {
    trace: 'Exhibit 1 — differential trace',
    attack: 'Exhibit 2 — live attack',
    feal: 'Exhibit 3 — FEAL-4',
    present: 'Exhibit 4 — PRESENT',
    sbox: 'S-box analysis',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}

