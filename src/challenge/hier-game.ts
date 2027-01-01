/**
 * The Challenge: you are a coalition of two classes. Derive the key of a class
 * neither of you may read.
 *
 * oracle.collude() — once per game — returns the public values (the modulus M and
 * every class's t) and the two coalition members' keys K = k0^t mod M. Return
 * {"key": "<the target's key as a decimal string>"}. Every game is fresh: a new
 * 1024-bit RSA modulus, a new k0, new primes in the assignment.
 *
 * Exact best success of the gcd route (derived before coding, brief H):
 *   ad-hoc       Payroll + Lab, t = a², b² with gcd 1: they compute k0 itself, the
 *                Director's key. 1.
 *   ad-hoc-any   uniform over the 29 (pair, target) cases in which neither member may
 *                read the target; the gcd of the pair divides the target's t in 11 of
 *                them for every assignment (1, a, b, a², ab, b²). 11/29.
 *   akl-taylor   the same 29 cases under Akl–Taylor's primes: the gcd never divides.
 *                0 — going on would mean extracting a root modulo M.
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { modPow, randomUnit, rsaModulus } from '../hier/bigmath';
import { adHoc, descendants, LAB, PAYROLL, DIRECTOR, primeAssignment, SIX } from '../hier/poset';
import { buffered, DEFAULT_RANDOM, randomInt, type RandomBytes } from '../rng';

export const EXERCISES = {
  'ad-hoc': { assignment: 'ad-hoc', pick: 'leaves', label: 'Ad hoc assignment: Payroll and Lab against the Director' },
  'ad-hoc-any': { assignment: 'ad-hoc', pick: 'any', label: 'Ad hoc assignment: any two classes, any key neither may read' },
  'akl-taylor': { assignment: 'primes', pick: 'any', label: 'Akl–Taylor primes: any two classes, any key neither may read' },
} as const satisfies Record<string, { assignment: 'ad-hoc' | 'primes'; pick: 'leaves' | 'any'; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;

export const MODULUS_BITS = 1024;
/** The primes below 256: small enough that every t stays a safe integer on the wire. */
export const SMALL_PRIMES: readonly number[] = Array.from({ length: 256 }, (_, i) => i).filter((n) => n > 1 && Array.from({ length: n - 2 }, (_, k) => k + 2).every((d) => n % d !== 0));

/** The (pair, target) cases in which neither member may read the target, in a fixed order. */
export const CASES: readonly (readonly [number, number, number])[] = (() => {
  const out: [number, number, number][] = [];
  const n = SIX.names.length;
  for (let a = 0; a < n; a++) for (let b = a + 1; b < n; b++) for (let z = 0; z < n; z++) {
    if (!descendants(SIX, a).has(z) && !descendants(SIX, b).has(z)) out.push([a, b, z]);
  }
  return out;
})();

export const COLLUDE_MESSAGE = 'collude takes no arguments: call oracle.collude().';
export const ONCE_MESSAGE = 'Your coalition already pooled its keys in this game: oracle.collude() runs once.';
export const RETURN_MESSAGE = 'Return {"key": "<the key as a decimal string below M>"}.';
export const FIRST_MESSAGE = 'Pool your keys first: call oracle.collude().';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface HierAnswer { readonly key: string }

export interface HierView {
  /** The RSA modulus, as a decimal string. */
  readonly M: string;
  readonly classes: string[];
  /** Each class and the classes it may read (itself included). */
  readonly below: Record<string, string[]>;
  /** Each class's public t. */
  readonly t: Record<string, number>;
  /** The two coalition members and their keys K = k0^t mod M, as decimal strings. */
  readonly coalition: Record<string, string>;
  /** The class whose key you must derive. */
  readonly target: string;
}

/** Distinct random entries of SMALL_PRIMES. */
function drawPrimes(count: number, random: RandomBytes): bigint[] {
  const out = new Set<number>();
  while (out.size < count) out.add(SMALL_PRIMES[randomInt(SMALL_PRIMES.length, random)]);
  return [...out].map(BigInt);
}

/** One fresh game: the view and the target's key. */
export function deal(id: ExerciseId, random: RandomBytes): { view: HierView; key: bigint } {
  const ex = EXERCISES[id];
  const { n: M } = rsaModulus(MODULUS_BITS, random);
  const k0 = randomUnit(M, random);
  const t = ex.assignment === 'ad-hoc' ? adHoc(...(drawPrimes(2, random) as [bigint, bigint])) : primeAssignment(SIX, drawPrimes(6, random));
  const [a, b, z] = ex.pick === 'leaves' ? [PAYROLL, LAB, DIRECTOR] : CASES[randomInt(CASES.length, random)];
  const K = t.map((ti) => modPow(k0, ti, M));
  const names = SIX.names;
  const view: HierView = {
    M: M.toString(),
    classes: [...names],
    below: Object.fromEntries(names.map((nm, i) => [nm, [...descendants(SIX, i)].sort((x, y) => x - y).map((j) => names[j])])),
    t: Object.fromEntries(names.map((nm, i) => [nm, Number(t[i])])),
    coalition: { [names[a]]: K[a].toString(), [names[b]]: K[b].toString() },
    target: names[z],
  };
  return { view, key: K[z] };
}

const DECIMAL = /^(0|[1-9][0-9]*)$/;

export async function createHierGame(id: ExerciseId, random: RandomBytes = DEFAULT_RANDOM): Promise<StudentGame<HierAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const { view, key } = deal(id, buffered(random, 4096));
  const M = BigInt(view.M);
  const transcript: StudentQuery[] = [];
  let pooled = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): HierAnswer => {
    checkOpen();
    if (pooled === 0) return fail(new Error(FIRST_MESSAGE));
    const k = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && Object.keys(raw).length === 1 ? (raw as Record<string, unknown>).key : undefined;
    if (!(typeof k === 'string' && k.length <= 700 && DECIMAL.test(k) && BigInt(k) < M)) return fail(new TypeError(RETURN_MESSAGE));
    return { key: k };
  };
  return {
    oracles: Object.freeze({
      collude: async (argument: unknown) => {
        checkOpen();
        try {
          if (!(argument === undefined || (Array.isArray(argument) && argument.length === 0))) throw new TypeError(COLLUDE_MESSAGE);
          if (pooled >= 1) throw new RangeError(ONCE_MESSAGE);
          pooled++;
        } catch (error) {
          return fail(error);
        }
        transcript.push({ method: 'collude', input: Object.keys(view.coalition).join(' + '), output: `target ${view.target}` });
        return structuredClone(view) as unknown as WireValue;
      },
    }),
    parseResult,
    finish: async (answer: HierAnswer) => {
      const a = parseResult(answer);
      closed = true;
      const won = BigInt(a.key) === key;
      return {
        won,
        title: won ? `Derived: ${view.target}’s key` : 'Not derived',
        detail: won
          ? `Your coalition (${Object.keys(view.coalition).join(' and ')}) computed ${view.target}’s key, which neither member may derive alone.`
          : `You answered a number that is not ${view.target}’s key.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, coalition: Object.keys(view.coalition).join(' + '), target: view.target },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
