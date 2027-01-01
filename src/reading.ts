import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const AKL = '10.1145/357369.357372';
const MACKINNON = '10.1109/tc.1985.1676635';
const ATENIESE = '10.1145/1180405.1180441';
const ATALLAH = '10.1145/1455526.1455531';
const HMAC = '10.17487/RFC2104';
const GCM = '10.6028/NIST.SP.800-38D';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [AKL]: 'Akl and Taylor (ACM TOCS 1983)',
  [MACKINNON]: 'MacKinnon, Taylor, Meijer and Akl (IEEE TC 1985)',
  [ATENIESE]: 'Ateniese, De Santis, Ferrara and Masucci (ACM CCS 2006)',
  [ATALLAH]: 'Atallah, Blanton, Fazio and Frikken (ACM TISSEC 2009)',
  [HMAC]: 'RFC 2104 (HMAC)',
  [GCM]: 'NIST SP 800-38D (GCM)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-keys': [
    { paper: AKL, why: 'The scheme the exhibit runs: one secret k0, a public integer t for each class, and the key k0^t modulo an RSA modulus, so that a class derives a lower key by raising its own to a whole-number power. Read here through MacKinnon et al.’s restatement.' },
    { paper: MACKINNON, why: 'Their Fig. 2 is the prime assignment this exhibit uses: each class’s t multiplies the primes of the classes not below it, so t_holder divides t_target exactly when the target is below the holder.' },
  ],
  'panel-collusion': [
    { paper: MACKINNON, why: 'Section II shows that an ad hoc t can satisfy the divisibility rule and still let users combine keys, with the Fig. 1 example K_i^−2·K_j = k0, and states condition (b) on the gcd of the outsiders’ t. Section III builds the canonical assignment of Fig. 3 from chains of prime powers.' },
  ],
  'panel-expire': [
    { paper: ATENIESE, why: 'Section 4.2 of the full version describes Yeh’s RSA-based time-bound scheme (their Fig. 3) and breaks it: two subscribers in different classes and overlapping weeks combine their secrets by extended Euclid (their Lemma 4.10) into a key neither was given. The paper then gives provably secure constructions.' },
  ],
  'panel-edges': [
    { paper: ATALLAH, why: 'Section 5’s scheme: a secret and a public label per class, t and k derived from them with a pseudorandom function, and a public encrypted token on every edge. Section 5 proves it secure against collusion from the pseudorandom function and the cipher.' },
    { paper: HMAC, why: 'The pseudorandom function F in the edge tokens; the page checks it against RFC 4231’s test cases with a key longer than a block.' },
    { paper: GCM, why: 'The cipher Enc that protects each edge token; an edge that fails GCM’s authentication tag stops the derivation.' },
  ],
  'panel-dynamic': [
    { paper: ATALLAH, why: 'Section 6 handles changes: deleting an edge relabels the classes below it, so their keys change while their secrets do not, and adding a class adds its edges. No secret is handed out again.' },
  ],
  challenge: [
    { paper: MACKINNON, why: 'The attack the game asks for: a coalition combines its keys by extended Euclid into k0 to the power gcd of its t, and wins exactly when that gcd divides the target’s t.' },
    { paper: AKL, why: 'The prime assignment of the third exercise, under which every outsider’s t carries the target’s prime and the gcd never divides.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-keys': 'Keys down, never up',
  'panel-collusion': 'Two classes, one key',
  'panel-expire': 'Keys that expire',
  'panel-edges': 'Edge tokens',
  'panel-dynamic': 'Adding and revoking',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
