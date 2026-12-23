import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is
 * written into index.html and README.md by scripts/reading-sync.mjs
 * (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The entries the Challenge card cites, in card order, with the short name each
 * card link shows. */
const CHALLENGE_SOURCES = [
  { doi: '10.1007/3-540-38424-3_1', short: 'Biham and Shamir (1991)' },
  { doi: '10.46586/tosc.v2017.i2.203-227', short: 'Canteaut et al. (2017)' },
  { doi: '10.46586/tosc.v2025.i3.475-515', short: 'Peyrin et al. (2025)' },
] as const;
const CHALLENGE_PART = 'Challenge: ';

function challengeReading(): ReadingData {
  const papers: Record<string, ReadingPaper> = {};
  const entries = CHALLENGE_SOURCES.map(({ doi, short }) => {
    const record = READING_LIST.find((entry) => entry.doi === doi);
    const at = record?.note.lastIndexOf(CHALLENGE_PART) ?? -1;
    if (!record || at < 0) throw new Error(`The Challenge cites ${doi}; src/reading.json must list it with a "Challenge:" note.`);
    papers[doi] = {
      doi,
      cite: record.citation.replace(/\.$/, ''),
      short,
      library: record.catalogId,
      checkedUtc: record.checkedUtc,
    };
    return { paper: doi, why: record.note.slice(at + CHALLENGE_PART.length) };
  });
  return { papers, exhibits: { challenge: entries }, labels: {} };
}

export function withReading(id: 'challenge', card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(challengeReading(), id, card);
}
