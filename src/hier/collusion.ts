/**
 * The coalition attack on an Akl–Taylor assignment (Akl and Taylor 1983, §3.2,
 * Proposition 2 and the Fig. 1 break; restated in MacKinnon et al. §II).
 *
 * Classes that pool their keys K_s = k0^{t_s} can compute any product of integer
 * powers of them, i.e. k0^{Σ c_s·t_s}. Extended Euclid gives coefficients with
 * Σ c_s·t_s = g = gcd of their t's, so the coalition holds k0^g — and then every
 * K_x with g | t_x, as (k0^g)^{t_x / g}. Negative coefficients use modular inverses.
 *
 * INVARIANT 3: the attack's input has only the public values (M and every t) and
 * the coalition's own keys. There is no field for k0.
 */
import { egcdMany, modPow } from './bigmath';
import { descendants, type Poset } from './poset';

export interface CoalitionInput {
  readonly M: bigint;
  readonly t: readonly bigint[];
  /** The coalition: each member's class and the key that class was given. */
  readonly members: readonly { readonly cls: number; readonly key: bigint }[];
  readonly target: number;
}

export type CoalitionResult =
  | { kind: 'refused'; reason: string }
  | {
      kind: 'attacked';
      g: bigint;
      coeffs: bigint[];
      /** Π K_s^{c_s} mod M = k0^g. */
      kg: bigint;
      /** g | t_target. */
      divides: boolean;
      /** (k0^g)^{t_target / g}, when g divides t_target. */
      key: bigint | null;
    };

export const COALITION_SIZE_MESSAGE = 'A coalition needs at least two classes.';

export function coalitionAttack(P: Poset, input: CoalitionInput): CoalitionResult {
  const { M, t, members, target } = input;
  if (members.length < 2) return { kind: 'refused', reason: COALITION_SIZE_MESSAGE };
  if (new Set(members.map((m) => m.cls)).size !== members.length) return { kind: 'refused', reason: 'Each class may join the coalition once.' };
  const alone = members.find((m) => descendants(P, m.cls).has(target));
  if (alone) return { kind: 'refused', reason: `Not a collusion: ${P.names[alone.cls]} may derive ${P.names[target]}’s key on its own.` };
  const { g, coeffs } = egcdMany(members.map((m) => t[m.cls]));
  // k0^g = Π K_s^{c_s}: a product of the coalition's own keys, nothing else.
  const kg = members.reduce((acc, m, i) => (acc * modPow(m.key, coeffs[i], M)) % M, 1n);
  const divides = t[target] % g === 0n;
  return { kind: 'attacked', g, coeffs, kg, divides, key: divides ? modPow(kg, t[target] / g, M) : null };
}

export interface GridCell {
  readonly a: number;
  readonly b: number;
  readonly target: number;
  readonly g: bigint;
  /** The coalition's computed key equals the authority's K_target. */
  readonly exposed: boolean;
}

/** Every pair of classes against every target neither may derive on its own, attacked for real. */
export function pairGrid(P: Poset, M: bigint, t: readonly bigint[], K: readonly bigint[]): GridCell[] {
  const out: GridCell[] = [];
  for (let a = 0; a < P.names.length; a++) for (let b = a + 1; b < P.names.length; b++) {
    const da = descendants(P, a);
    const db = descendants(P, b);
    for (let target = 0; target < P.names.length; target++) {
      if (da.has(target) || db.has(target)) continue;
      const r = coalitionAttack(P, { M, t, members: [{ cls: a, key: K[a] }, { cls: b, key: K[b] }], target });
      if (r.kind !== 'attacked') continue;
      out.push({ a, b, target, g: r.g, exposed: r.key !== null && r.key === K[target] });
    }
  }
  return out;
}
