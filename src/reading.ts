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
const YEH05 = '10.1145/1099554.1099629';
const YEH08 = '10.1016/j.ipl.2007.08.017';
const ATENIESE = '10.1145/1180405.1180441';
const ATALLAH = '10.1145/1455526.1455531';
const HMAC = '10.17487/RFC2104';
const GCM = '10.6028/NIST.SP.800-38D';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [AKL]: 'Akl and Taylor (ACM TOCS 1983)',
  [MACKINNON]: 'MacKinnon, Taylor, Meijer and Akl (IEEE TC 1985)',
  [YEH05]: 'Yeh (ACM CIKM 2005)',
  [YEH08]: 'Yeh (Information Processing Letters 2008)',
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
    { paper: AKL, why: 'The scheme the exhibit runs (Section 3.2): one secret k0, a public integer t for each class, and the key k0^t modulo an RSA modulus, so that a class derives a lower key by raising its own to a whole-number power. Its prime assignment, eq. (2) and Fig. 2, gives the t values: each class’s t multiplies the primes of the classes not below it.' },
  ],
  'panel-collusion': [
    { paper: AKL, why: 'Section 3.2 gives the ad hoc assignment of Fig. 1 and its break, K_i^−2·K_j = k0; Proposition 2, that a group can compute a key exactly when the gcd of its t divides the key’s t; and Proposition 3, that the prime assignment stops every coalition. Appendix A rests this on the belief that roots modulo M are as hard as factoring M.' },
    { paper: MACKINNON, why: 'Section II reprints Akl and Taylor’s Figs. 1 and 2 and writes the gcd condition as condition (b). Section III builds the canonical assignment of Fig. 3 from chains of prime powers, and Theorem 2 shows that every minimal assignment meeting conditions (a) and (b) is canonical.' },
  ],
  'panel-expire': [
    { paper: YEH05, why: 'The scheme the exhibit runs (Section 2): an RSA modulus, a public exponent per class and per period with secret inverses, and one user key for an interval of periods. Section 3 claims it resists collusion.' },
    { paper: YEH08, why: 'The journal version: the same construction with a set of periods per user instead of an interval. The same attack applies.' },
    { paper: ATENIESE, why: 'Section 4.2 of the full version restates Yeh’s scheme (their Fig. 3) and breaks it: two subscribers in different classes and overlapping weeks combine their secrets by extended Euclid (their Lemma 4.10) into a key neither was given. The paper then gives provably secure constructions.' },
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
    { paper: AKL, why: 'The attack the game asks for, their Proposition 2: a coalition combines its keys by extended Euclid into k0 to the power gcd of its t, and wins exactly when that gcd divides the target’s t. Their prime assignment is the third exercise, under which every outsider’s t carries the target’s prime and the gcd never divides.' },
    { paper: MACKINNON, why: 'Condition (b), the name the worksheet’s question uses for the gcd condition.' },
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
