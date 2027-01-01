/**
 * The access hierarchy: a poset of security classes, drawn as a DAG of "may read"
 * edges from a higher class to a lower one. Throughout the lab it is MacKinnon et
 * al.'s six-class example (IEEE TC 1985, Figs. 1–3) with plain names.
 *
 *              Director
 *             /        \
 *        Finance      Research
 *        /     \      /     \
 *   Payroll    Audit         Lab
 *
 * "i ≤ j" means class j may read class i (i is j itself or below it).
 */

export interface Poset {
  readonly names: readonly string[];
  /** children[i]: the classes directly below i (the Hasse diagram's edges). */
  readonly children: readonly (readonly number[])[];
}

export const DIRECTOR = 0;
export const FINANCE = 1;
export const RESEARCH = 2;
export const PAYROLL = 3;
export const AUDIT = 4;
export const LAB = 5;

export const SIX: Poset = {
  names: ['Director', 'Finance', 'Research', 'Payroll', 'Audit', 'Lab'],
  children: [[FINANCE, RESEARCH], [PAYROLL, AUDIT], [AUDIT, LAB], [], [], []],
};

/** Every class i may read: i itself and everything reachable below it. */
export function descendants(P: Poset, i: number): Set<number> {
  const out = new Set<number>([i]);
  const stack = [i];
  while (stack.length) {
    const x = stack.pop()!;
    for (const y of P.children[x]) if (!out.has(y)) {
      out.add(y);
      stack.push(y);
    }
  }
  return out;
}

/** i ≤ j: class j may read class i. */
export const below = (P: Poset, i: number, j: number): boolean => descendants(P, j).has(i);

/** The Hasse edges as [from, to] pairs (from may read to). */
export const edges = (P: Poset): [number, number][] => P.children.flatMap((cs, i) => cs.map((c) => [i, c] as [number, number]));

/** A shortest downward path from i to j, or null when j is not below i. */
export function path(P: Poset, i: number, j: number): number[] | null {
  const prev = new Map<number, number>([[i, -1]]);
  const queue = [i];
  while (queue.length) {
    const x = queue.shift()!;
    if (x === j) break;
    for (const y of P.children[x]) if (!prev.has(y)) {
      prev.set(y, x);
      queue.push(y);
    }
  }
  if (!prev.has(j)) return null;
  const out: number[] = [];
  for (let x = j; x !== -1; x = prev.get(x)!) out.unshift(x);
  return out;
}

/** A copy of P with a new class added directly below `parent`. */
export function withClass(P: Poset, name: string, parent: number): Poset {
  return { names: [...P.names, name], children: [...P.children.map((c, i) => (i === parent ? [...c, P.names.length] : [...c])), []] };
}

/** A copy of P without the edge from → to (to stays in the poset; from loses it). */
export function withoutEdge(P: Poset, from: number, to: number): Poset {
  if (!P.children[from].includes(to)) throw new RangeError(`${P.names[from]} has no edge to ${P.names[to]}`);
  return { names: [...P.names], children: P.children.map((c, i) => (i === from ? c.filter((x) => x !== to) : [...c])) };
}

// ── The three assignments of MacKinnon et al. ────────────────────────────────

/** Fig. 1: an ad hoc assignment that satisfies the divisibility condition. */
export const FIG1: readonly bigint[] = [1n, 2n, 3n, 4n, 6n, 9n];

/** The ad hoc family (1, a, b, a², ab, b²) of which Fig. 1 is a = 2, b = 3 (used by the Challenge). */
export const adHoc = (a: bigint, b: bigint): bigint[] => [1n, a, b, a * a, a * b, b * b];

/** Fig. 2's primes: Director 2, Finance 3, Research 5, Payroll 7, Audit 11, Lab 13. */
export const FIG2_PRIMES: readonly bigint[] = [2n, 3n, 5n, 7n, 11n, 13n];

/**
 * Akl–Taylor's assignment (MacKinnon et al. eq. (2)): t_i = Π p_j over the classes j
 * NOT below i. Then t_j | t_i exactly when i ≤ j, and p_i ∤ t_i blocks coalitions.
 */
export function primeAssignment(P: Poset, primes: readonly bigint[]): bigint[] {
  if (primes.length !== P.names.length) throw new RangeError('one prime per class');
  return P.names.map((_, i) => {
    const d = descendants(P, i);
    return primes.reduce((acc, p, j) => (d.has(j) ? acc : acc * p), 1n);
  });
}

/** Fig. 3's chains (top to bottom) and their primes: {Director, Finance, Payroll} 2, {Research, Audit} 3, {Lab} 5. */
export const FIG3_CHAINS: readonly (readonly number[])[] = [[DIRECTOR, FINANCE, PAYROLL], [RESEARCH, AUDIT], [LAB]];
export const FIG3_PRIMES: readonly bigint[] = [2n, 3n, 5n];

const gcdN = (a: bigint, b: bigint): bigint => (b === 0n ? a : gcdN(b, a % b));
const lcm = (a: bigint, b: bigint): bigint => (a / gcdN(a, b)) * b;

/**
 * The canonical assignment (MacKinnon et al. §III): the m-th class from the top of a
 * chain with prime p gets n_i = p^m, and t_i = lcm of n_j over the classes j NOT below i.
 */
export function canonicalAssignment(P: Poset, chains: readonly (readonly number[])[], primes: readonly bigint[]): { n: bigint[]; t: bigint[] } {
  const n = new Array<bigint>(P.names.length).fill(0n);
  chains.forEach((chain, c) => chain.forEach((i, m) => {
    if (m > 0 && !below(P, i, chain[m - 1])) throw new RangeError(`chain ${c} is not totally ordered`);
    n[i] = primes[c] ** BigInt(m + 1);
  }));
  if (n.some((x) => x === 0n)) throw new RangeError('every class must lie on exactly one chain');
  const t = P.names.map((_, i) => {
    const d = descendants(P, i);
    return n.reduce((acc, nj, j) => (d.has(j) ? acc : lcm(acc, nj)), 1n);
  });
  return { n, t };
}

export type AssignmentId = 'fig1' | 'fig2' | 'fig3';

export const ASSIGNMENTS: Readonly<Record<AssignmentId, { label: string; short: string; t: () => bigint[] }>> = {
  fig1: { label: 'Ad hoc (MacKinnon et al., Fig. 1)', short: 'ad hoc', t: () => [...FIG1] },
  fig2: { label: 'Akl–Taylor primes (Fig. 2)', short: 'primes', t: () => primeAssignment(SIX, FIG2_PRIMES) },
  fig3: { label: 'Canonical (Fig. 3)', short: 'canonical', t: () => canonicalAssignment(SIX, FIG3_CHAINS, FIG3_PRIMES).t },
};
