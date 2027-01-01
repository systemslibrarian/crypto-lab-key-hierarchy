/**
 * The worked program and the control, written once in TypeScript so the unit tests
 * and the shared fixtures run exactly what python/solutions/*.py do.
 */
import { egcd, modPow } from '../hier/bigmath';

type View = { M: string; t: Record<string, number>; coalition: Record<string, string>; target: string };
type Oracle = { collude(): Promise<unknown> };

/** The gcd route: k0^g from the two keys by extended Euclid, then (k0^g)^{t_target / g} if g divides t_target. */
export async function worked(oracle: Oracle): Promise<{ key: string }> {
  const v = (await oracle.collude()) as View;
  const M = BigInt(v.M);
  const [[a, ka], [b, kb]] = Object.entries(v.coalition);
  const { g, x, y } = egcd(BigInt(v.t[a]), BigInt(v.t[b]));
  const kg = (modPow(BigInt(ka), x, M) * modPow(BigInt(kb), y, M)) % M;
  const tt = BigInt(v.t[v.target]);
  if (tt % g !== 0n) return { key: '0' };
  return { key: modPow(kg, tt / g, M).toString() };
}

/** Control: answer with a coalition member's own key — a real key, of the wrong class. */
export async function control(oracle: Oracle): Promise<{ key: string }> {
  const v = (await oracle.collude()) as View;
  return { key: Object.values(v.coalition)[0] };
}
