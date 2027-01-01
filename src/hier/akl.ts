/**
 * Akl–Taylor key assignment (ACM TOCS 1983, §3.2, eq. (1)).
 *
 * The authority picks an RSA modulus M = p·q and a secret k0; class i gets the
 * public integer t_i and the key K_i = k0^{t_i} mod M. A class j above i derives
 * K_i = K_j^{t_i / t_j} mod M — possible exactly when t_j divides t_i. Going the
 * other way would mean taking a root modulo M, the problem RSA rests on.
 */
import { egcdMany, modPow, randomUnit } from './bigmath';
import { descendants, type Poset } from './poset';
import type { RandomBytes } from '../rng';

export interface AklKeys {
  readonly M: bigint;
  /** The authority's secret. Shown on the page (a teaching demo) and never passed to an attack. */
  readonly k0: bigint;
  readonly t: readonly bigint[];
  readonly K: readonly bigint[];
}

export function aklKeys(M: bigint, k0: bigint, t: readonly bigint[]): AklKeys {
  return { M, k0, t: [...t], K: t.map((ti) => modPow(k0, ti, M)) };
}

export const freshAklKeys = (M: bigint, t: readonly bigint[], random: RandomBytes): AklKeys => aklKeys(M, randomUnit(M, random), t);

export type Derivation =
  | { ok: true; exponent: bigint; key: bigint }
  | { ok: false; reason: string };

/**
 * Class `from`, holding K_from, derives class `to`'s key: K_from^{t_to / t_from} mod M.
 * Refused when t_from does not divide t_to — that quotient is not an integer.
 */
export function derive(M: bigint, t: readonly bigint[], from: number, Kfrom: bigint, to: number): Derivation {
  if (t[to] % t[from] !== 0n) return { ok: false, reason: `t_target / t_you = ${t[to]} / ${t[from]} is not an integer` };
  const exponent = t[to] / t[from];
  return { ok: true, exponent, key: modPow(Kfrom, exponent, M) };
}

export interface ClassCheck {
  readonly from: number;
  readonly to: number;
  /** The poset says `from` may read `to`. */
  readonly entitled: boolean;
  /** The derivation produced a key equal to the authority's K_to. */
  readonly derived: boolean;
  readonly ok: boolean;
}

/**
 * Condition (a), computed by RUNNING every derivation: each class derives, and
 * gets the authority's key for, exactly the classes below it — and no other.
 * (A derivation that produces a wrong key counts as not derived.)
 */
export function classChecks(P: Poset, keys: AklKeys): ClassCheck[] {
  const out: ClassCheck[] = [];
  P.names.forEach((_, from) => {
    const d = descendants(P, from);
    P.names.forEach((__, to) => {
      const r = derive(keys.M, keys.t, from, keys.K[from], to);
      const derived = r.ok && r.key === keys.K[to];
      const entitled = d.has(to);
      out.push({ from, to, entitled, derived, ok: derived === entitled });
    });
  });
  return out;
}

export interface ConditionB {
  readonly cls: number;
  /** The classes that may NOT read cls. */
  readonly outsiders: number[];
  /** gcd of their t's. */
  readonly g: bigint;
  /** Akl–Taylor's Proposition 2, as MacKinnon et al.'s condition (b): g does not divide t_cls. */
  readonly holds: boolean;
}

/** Condition (b) for every class: gcd of t_j over the classes j that may not read i must not divide t_i. */
export function conditionB(P: Poset, t: readonly bigint[]): ConditionB[] {
  return P.names.map((_, i) => {
    const outsiders = P.names.map((__, j) => j).filter((j) => !descendants(P, j).has(i));
    const g = outsiders.length ? egcdMany(outsiders.map((j) => t[j])).g : 0n;
    return { cls: i, outsiders, g, holds: outsiders.length === 0 || t[i] % g !== 0n };
  });
}
