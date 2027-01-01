/**
 * Expected values come from the papers (Akl–Taylor Figs. 1–2, MacKinnon et al. Fig. 3,
 * Yeh 2005 and 2008, Ateniese et al. §4.2), from RFC 4231 and the GCM specification, or from the brief author's
 * independent Python computation (docs/brief.md, acceptance checks A–G) — never from
 * this implementation's output.
 */
import { describe, expect, it } from 'vitest';
import { aklKeys, classChecks, conditionB, derive, freshAklKeys } from './akl';
import { abffFrom, deriveAbff, EdgeRejected, gcmDecrypt, gcmEncrypt, fromHex, hmacSha256, reachable, setupAbff, toHex, edgeName } from './abff';
import { abbrev, bitLength, egcd, egcdMany, isProbablePrime, modInverse, modPow, NotInvertible, randomPrime, rsaModulus } from './bigmath';
import { coalitionAttack, COALITION_SIZE_MESSAGE, pairGrid } from './collusion';
import { abffAddClass, abffRevokeEdge, aklAddClass, aklRevokeEdge, opens } from './dynamic';
import { adHoc, ASSIGNMENTS, assertPoset, AUDIT, canonicalAssignment, MalformedPoset, withClass, DIRECTOR, FIG1, FIG2_PRIMES, FIG3_CHAINS, FIG3_PRIMES, FINANCE, LAB, PAYROLL, primeAssignment, RESEARCH, SIX, withoutEdge } from './poset';
import { authorityKey, collude, COLLUSION_SHAPE_MESSAGE, der, derExponent, eRoot, privateInfo, setupYeh, subscriberChecks, yehFrom, yehScheme, type Subscriber } from './yeh';
import { seededBytes } from '../testing/seeded';

const ORDER = ['Director', 'Finance', 'Research', 'Payroll', 'Audit', 'Lab'];

describe('big-integer arithmetic', () => {
  it('extended Euclid: Bézout identities, signs, and a list gcd', () => {
    for (const [a, b] of [[240n, 46n], [7n, 23n], [4n, 9n], [0n, 5n], [-12n, 18n]]) {
      const { g, x, y } = egcd(a, b);
      expect(a * x + b * y).toBe(g);
      expect(g >= 0n).toBe(true);
    }
    expect(egcd(240n, 46n).g).toBe(2n);
    const m = egcdMany([4290n, 2730n, 2310n]);
    expect(m.g).toBe(2n * 3n * 5n); // the three leaves' t in Fig. 2 share the primes of the classes above them
    expect(m.coeffs.reduce((s, c, i) => s + c * [4290n, 2730n, 2310n][i], 0n)).toBe(m.g);
  });
  it('modular inverse is checked, and a non-unit fails closed (invariant 4)', () => {
    expect(modInverse(7n, 3120n)).toBe(1783n); // 7·1783 = 12481 = 4·3120 + 1
    expect(() => modInverse(61n, 3233n)).toThrow(NotInvertible);
    expect(modPow(2401n, -2n, 3233n) * 2401n * 2401n % 3233n).toBe(1n);
    expect(() => modPow(61n, -1n, 3233n)).toThrow(NotInvertible);
  });
  it('Miller–Rabin: known primes, Carmichael numbers and a Mersenne composite', () => {
    const r = seededBytes(1);
    for (const p of [2n, 3n, 65537n, 2n ** 61n - 1n, 2n ** 127n - 1n, 1019n, 1031n]) expect(isProbablePrime(p, r), String(p)).toBe(true);
    for (const c of [1n, 561n, 1105n, 8911n, 2n ** 67n - 1n, 1019n * 1031n, 2n ** 128n + 1n]) expect(isProbablePrime(c, r), String(c)).toBe(false);
  });
  it('an RSA modulus has exactly the requested size and two distinct prime factors', () => {
    const r = seededBytes(2);
    const p = randomPrime(64, r);
    expect(bitLength(p)).toBe(64);
    const { n, p: a, q: b } = rsaModulus(512, r);
    expect(bitLength(n)).toBe(512);
    expect(a * b).toBe(n);
    expect(a).not.toBe(b);
    expect(isProbablePrime(a, r) && isProbablePrime(b, r)).toBe(true);
    expect(abbrev(2n ** 200n)).toMatch(/^1000000000…000000$/);
  });
});

describe('MacKinnon et al.’s three assignments (paper values, brief A)', () => {
  it('Fig. 2: Akl–Taylor’s primes give t = 1, 2·5·13, 2·3·7, 2·3·5·11·13, 2·3·5·7·13, 2·3·5·7·11', () => {
    expect(primeAssignment(SIX, FIG2_PRIMES)).toEqual([1n, 130n, 42n, 4290n, 2730n, 2310n]);
  });
  it('Fig. 3: the canonical assignment gives n = 2, 4, 3, 8, 9, 5 and t = 1, 30, 8, 180, 120, 72', () => {
    const { n, t } = canonicalAssignment(SIX, FIG3_CHAINS, FIG3_PRIMES);
    expect(n).toEqual([2n, 4n, 3n, 8n, 9n, 5n]);
    expect(t).toEqual([1n, 30n, 8n, 180n, 120n, 72n]);
    expect(() => canonicalAssignment(SIX, [[DIRECTOR, FINANCE, LAB], [RESEARCH, AUDIT], [PAYROLL]], FIG3_PRIMES)).toThrow('not totally ordered');
  });
  it('condition (b): fails on Fig. 1 for Director, Finance, Research and Audit; holds on Figs. 2 and 3 with the brief’s gcds', () => {
    const b1 = conditionB(SIX, FIG1);
    expect(b1.filter((c) => !c.holds).map((c) => ORDER[c.cls])).toEqual(['Director', 'Finance', 'Research', 'Audit']);
    expect(conditionB(SIX, ASSIGNMENTS.fig2.t()).map((c) => [c.g, c.holds])).toEqual([[2n, true], [6n, true], [10n, true], [42n, true], [330n, true], [130n, true]]);
    expect(conditionB(SIX, ASSIGNMENTS.fig3.t()).map((c) => [c.g, c.holds])).toEqual([[2n, true], [4n, true], [6n, true], [8n, true], [36n, true], [30n, true]]);
  });
});

describe('Akl–Taylor keys and derivation (brief B)', () => {
  it('hand-checkable KAT, M = 61·53, k0 = 7, Fig. 1: K = 7, 49, 343, 2401, 1261, 2534', () => {
    expect(aklKeys(3233n, 7n, FIG1).K).toEqual([7n, 49n, 343n, 2401n, 1261n, 2534n]);
  });
  it('mid-size KAT, M = 1009·1013, k0 = 5: Figs. 2 and 3', () => {
    expect(aklKeys(1022117n, 5n, ASSIGNMENTS.fig2.t()).K).toEqual([5n, 710830n, 12808n, 342570n, 15984n, 848878n]);
    expect(aklKeys(1022117n, 5n, ASSIGNMENTS.fig3.t()).K).toEqual([5n, 290239n, 390625n, 280108n, 237878n, 963700n]);
  });
  it('a higher class derives a lower key as K^{t_to / t_from}; upward is refused as a non-integer quotient', () => {
    const k = aklKeys(1022117n, 5n, ASSIGNMENTS.fig2.t());
    const d = derive(k.M, k.t, FINANCE, k.K[FINANCE], AUDIT);
    expect(d).toEqual({ ok: true, exponent: 21n, key: 15984n }); // 2730 / 130 = 21
    const up = derive(k.M, k.t, AUDIT, k.K[AUDIT], FINANCE);
    expect(up.ok).toBe(false);
    if (!up.ok) expect(up.reason).toBe('t_target / t_you = 130 / 2730 is not an integer');
    expect(derive(k.M, k.t, FINANCE, k.K[FINANCE], LAB).ok).toBe(false); // sideways
  });
  it('condition (a) holds for all three assignments: 36 of 36 class checks pass, computed by derivation', () => {
    const r = seededBytes(3);
    const { n } = rsaModulus(256, r);
    for (const id of ['fig1', 'fig2', 'fig3'] as const) {
      const checks = classChecks(SIX, freshAklKeys(n, ASSIGNMENTS[id].t(), r));
      expect(checks).toHaveLength(36);
      expect(checks.every((c) => c.ok), id).toBe(true);
      expect(checks.filter((c) => c.entitled).length).toBe(6 + 3 + 3 + 1 + 1 + 1);
    }
  });
  it('a class check fails when a derivation gives a wrong key (Lab’s t a multiple of Finance’s and Audit’s)', () => {
    const bad = aklKeys(1022117n, 5n, [1n, 2n, 3n, 4n, 6n, 18n]); // 18 is a multiple of 2 and 6, yet Lab is below neither Finance nor Audit
    const failed = classChecks(SIX, bad).filter((c) => !c.ok);
    expect(failed.map((c) => [ORDER[c.from], ORDER[c.to]])).toEqual([['Finance', 'Lab'], ['Audit', 'Lab']]);
  });
});

describe('the coalition attack (MacKinnon et al. §II; brief B, C)', () => {
  it('the paper’s own example: K_Payroll^{-2}·K_Lab = k0 (M = 3233, k0 = 7)', () => {
    const k = aklKeys(3233n, 7n, FIG1);
    const r = coalitionAttack(SIX, { M: k.M, t: k.t, members: [{ cls: PAYROLL, key: k.K[PAYROLL] }, { cls: LAB, key: k.K[LAB] }], target: DIRECTOR });
    expect(r.kind).toBe('attacked');
    if (r.kind !== 'attacked') return;
    expect(r.g).toBe(1n);
    expect(r.coeffs[0] * 4n + r.coeffs[1] * 9n).toBe(1n);
    expect(r.kg).toBe(7n);
    expect(r.key).toBe(7n);
  });
  it('the pair grid: 29 cases; Fig. 1 falls in 11, Figs. 2 and 3 in none — over a real 512-bit modulus', () => {
    const r = seededBytes(4);
    const { n } = rsaModulus(512, r);
    const counts = (['fig1', 'fig2', 'fig3'] as const).map((id) => {
      const k = freshAklKeys(n, ASSIGNMENTS[id].t(), r);
      const grid = pairGrid(SIX, k.M, k.t, k.K);
      expect(grid).toHaveLength(29);
      return grid.filter((c) => c.exposed).length;
    });
    expect(counts).toEqual([11, 0, 0]);
    const k = freshAklKeys(n, FIG1, r);
    const exposed = pairGrid(SIX, k.M, k.t, k.K).filter((c) => c.exposed).map((c) => `${ORDER[c.a]}+${ORDER[c.b]}>${ORDER[c.target]}`);
    expect(exposed).toContain('Payroll+Lab>Director');
    expect(exposed).toContain('Finance+Research>Director');
  });
  it('every ad hoc assignment (1, a, b, a², ab, b²) checked falls in 11 of the 29 cases', () => {
    const r = seededBytes(5);
    const { n } = rsaModulus(256, r);
    for (const [a, b] of [[5n, 7n], [11n, 2n], [251n, 241n]]) {
      const k = freshAklKeys(n, adHoc(a, b), r);
      expect(pairGrid(SIX, k.M, k.t, k.K).filter((c) => c.exposed).length, `${a},${b}`).toBe(11);
    }
  });
  it('against the primes the coalition stops at k0^g: Payroll + Lab hold k0^(2·3·5·11)', () => {
    const k = aklKeys(1022117n, 5n, ASSIGNMENTS.fig2.t());
    const r = coalitionAttack(SIX, { M: k.M, t: k.t, members: [{ cls: PAYROLL, key: k.K[PAYROLL] }, { cls: LAB, key: k.K[LAB] }], target: DIRECTOR });
    expect(r.kind === 'attacked' && r.g).toBe(330n);
    expect(r.kind === 'attacked' && r.kg).toBe(modPow(5n, 330n, 1022117n));
    expect(r.kind === 'attacked' && r.key).toBe(null);
  });
  it('FAIL-CLOSED: fewer than two classes, a repeated class, or a member who may read the target alone', () => {
    const k = aklKeys(3233n, 7n, FIG1);
    const one = coalitionAttack(SIX, { M: k.M, t: k.t, members: [{ cls: PAYROLL, key: k.K[PAYROLL] }], target: DIRECTOR });
    expect(one).toEqual({ kind: 'refused', reason: COALITION_SIZE_MESSAGE });
    const twice = coalitionAttack(SIX, { M: k.M, t: k.t, members: [{ cls: LAB, key: k.K[LAB] }, { cls: LAB, key: k.K[LAB] }], target: DIRECTOR });
    expect(twice.kind).toBe('refused');
    const alone = coalitionAttack(SIX, { M: k.M, t: k.t, members: [{ cls: FINANCE, key: k.K[FINANCE] }, { cls: LAB, key: k.K[LAB] }], target: AUDIT });
    expect(alone).toEqual({ kind: 'refused', reason: 'Not a collusion: Finance may derive Audit’s key on its own.' });
  });
  it('INVARIANT 3: the attack sees only public values and the members’ keys — two k0 with the same keys give the same output', () => {
    const k = aklKeys(3233n, 7n, FIG1);
    const input = { M: k.M, t: k.t, members: [{ cls: PAYROLL, key: k.K[PAYROLL] }, { cls: LAB, key: k.K[LAB] }], target: RESEARCH };
    expect(Object.keys(input)).toEqual(['M', 't', 'members', 'target']);
    expect(coalitionAttack(SIX, input)).toEqual(coalitionAttack(SIX, structuredClone(input)));
  });
});

describe('Yeh’s time-bound scheme and Ateniese et al.’s collusion (brief D)', () => {
  const A = yehFrom(1019n, 1031n, { u: 7n, v: 11n, w: 13n }, [0n, 17n, 19n, 23n, 29n], 3n);
  const alice: Subscriber = { name: 'Alice', cls: 'u', lambda: [1, 2], s: privateInfo(A, 'u', [1, 2]) };
  const bob: Subscriber = { name: 'Bob', cls: 'v', lambda: [2, 3], s: privateInfo(A, 'v', [2, 3]) };
  it('toy KAT: n = 1050589, k_u = 44319, k_v = 544496, k_w = 544428', () => {
    expect(A.pub.n).toBe(1050589n);
    expect(A.k).toEqual({ u: 44319n, v: 544496n, w: 544428n });
  });
  it('each subscriber derives exactly the (class, week) keys of the subscription: 12 checks each', () => {
    for (const s of [alice, bob]) {
      const c = subscriberChecks(A, s);
      expect(c).toHaveLength(12);
      expect(c.every((x) => x.ok)).toBe(true);
      expect(c.filter((x) => x.entitled)).toHaveLength(4);
    }
    const out = der(A.pub, alice, 'u', 3);
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.reason).toBe('week 3 is outside weeks 1–2');
  });
  it('the collusion: β = 345545, α = 330790, γ = 581059, γ^{g_2} = 486133 = k_{u,3}', () => {
    const r = collude(A.pub, alice, bob);
    expect([r.beta, r.alpha, r.gamma, r.key]).toEqual([345545n, 330790n, 581059n, 486133n]);
    expect(r.relationHolds && r.rootHolds).toBe(true);
    expect(7n * r.a + 23n * r.b).toBe(1n);
    expect(authorityKey(A, 'u', 3)).toBe(486133n);
    expect(subscriberChecks(A, alice).find((c) => c.cls === 'u' && c.t === 3)?.entitled).toBe(false);
    expect(subscriberChecks(A, bob).find((c) => c.cls === 'u' && c.t === 3)?.entitled).toBe(false);
  });
  it('over a fresh 512-bit modulus the coalition again gets k_{u,3}', () => {
    const B = setupYeh(512, seededBytes(6));
    const a: Subscriber = { name: 'Alice', cls: 'u', lambda: [1, 2], s: privateInfo(B, 'u', [1, 2]) };
    const b: Subscriber = { name: 'Bob', cls: 'v', lambda: [2, 3], s: privateInfo(B, 'v', [2, 3]) };
    expect(collude(B.pub, a, b).key).toBe(authorityKey(B, 'u', 3));
    expect(subscriberChecks(B, a).every((c) => c.ok) && subscriberChecks(B, b).every((c) => c.ok)).toBe(true);
  });
  it('FAIL-CLOSED: the wrong shape of coalition is refused', () => {
    expect(() => collude(A.pub, bob, alice)).toThrow(COLLUSION_SHAPE_MESSAGE);
    expect(() => collude(A.pub, alice, { ...bob, lambda: [3, 4] })).toThrow(COLLUSION_SHAPE_MESSAGE);
  });
});

describe('Yeh’s own papers (CIKM 2005 §2–3; IPL 2008 §2–3), checked against the lab’s implementation', () => {
  // Yeh’s Fig. 1: C1 above C2 and C3; C4 and C5 below C2; C5 and C6 below C3. Each class with the
  // classes C_k ⪯ C_i, itself included. Toy parameters; every expected number below was computed by
  // a separate Python script (pow(·, −1, φ) and pow(a, ·, n)), not by this lab’s code.
  const FIG1 = { C1: ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'], C2: ['C2', 'C4', 'C5'], C3: ['C3', 'C5', 'C6'], C4: ['C4'], C5: ['C5'], C6: ['C6'] };
  const e = { C1: 7n, C2: 11n, C3: 13n, C4: 17n, C5: 19n, C6: 23n };
  const g = [0n, 29n, 31n, 37n, 41n, 43n]; // periods 1..5, as in Yeh’s example
  const Y = yehScheme(FIG1, 1019n, 1031n, e, g, 3n);
  const n = Y.n;
  const userKey = (c: keyof typeof FIG1, T: number[]) => modPow(Y.k[c], T.reduce((x, y) => (x * Y.h[y]) % Y.phi, 1n), n);
  const K = (c: keyof typeof FIG1, t: number) => modPow(Y.k[c], Y.h[t], n);
  it('Yeh 2005 §2: class keys K_i = a^{Π d_k over C_k ⪯ C_i} for the six classes of his Fig. 1', () => {
    expect(n).toBe(1050589n);
    expect(['C1', 'C2', 'C3', 'C4', 'C5', 'C6'].map((c) => Y.k[c])).toEqual([692370n, 582932n, 330790n, 133386n, 461204n, 312628n]);
  });
  it('Yeh 2005 §2 example: a user in C2 for periods 2–4 derives exactly K2,2…K5,4 (9 of 30), and K5,3 = a^{d5 h3} = 508986', () => {
    const s = userKey('C2', [2, 3, 4]);
    expect(s).toBe(486690n);
    const got: string[] = [];
    for (const c of Object.keys(FIG1) as (keyof typeof FIG1)[]) for (let t = 1; t <= 5; t++) if (modPow(s, derExponent(FIG1, e, g, 'C2', [2, 3, 4], c, t), n) === K(c, t)) got.push(`${c},${t}`);
    expect(got).toEqual(['C2,2', 'C2,3', 'C2,4', 'C4,2', 'C4,3', 'C4,4', 'C5,2', 'C5,3', 'C5,4']);
    expect(derExponent(FIG1, e, g, 'C2', [2, 3, 4], 'C5', 3)).toBe(11n * 17n * 31n * 41n); // e2 e4 g2 g4, as Yeh writes it
    expect(modPow(s, 11n * 17n * 31n * 41n, n)).toBe(508986n);
    expect(K('C5', 3)).toBe(508986n);
    // §3, "Attack by an insider": the same formula aimed at C6 gives a^{h3}, not K6,3.
    expect(modPow(s, derExponent(FIG1, e, g, 'C2', [2, 3, 4], 'C6', 3), n)).toBe(1004219n);
    expect(K('C6', 3)).toBe(757429n);
  });
  it('Yeh 2005 §3: the pair he says cannot collude — A in C2 for periods 1–3, B in C5 for 1–5 — derives K2,5 = 222415 by Lemma 4.10’s root step', () => {
    const sA = userKey('C2', [1, 2, 3]);
    const sB = userKey('C5', [1, 2, 3, 4, 5]);
    const beta = modPow(sA, derExponent(FIG1, e, g, 'C2', [1, 2, 3], 'C2', 3), n); // A’s own K2,3 = a^{d2 d4 d5 h3}
    const w = modPow(sB, 29n * 31n * 41n, n); // a^{d5 h3 h5}, from B’s key and public g1 g2 g4
    expect(modPow(beta, 11n * 17n, n)).toBe(modPow(w, 43n, n)); // β^{e2 e4} = w^{g5} = a^{d5 h3}
    const r = eRoot(beta, 11n * 17n, w, 43n, n);
    expect(r.a * 11n * 17n + r.b * 43n).toBe(1n);
    expect(modPow(r.gamma, 11n * 17n, n)).toBe(w);
    expect(modPow(r.gamma, 37n, n)).toBe(222415n); // γ^{g3} = a^{d2 d4 d5 h5}
    expect(K('C2', 5)).toBe(222415n);
  });
  it('Yeh 2008 §3: his set-based example pair — A in C2 for {1, 3}, B in C5 for {1, 3, 5} — derives K2,5 the same way', () => {
    const sA = userKey('C2', [1, 3]);
    const sB = userKey('C5', [1, 3, 5]);
    const beta = modPow(sA, derExponent(FIG1, e, g, 'C2', [1, 3], 'C2', 3), n);
    const w = modPow(sB, 29n, n);
    expect(modPow(eRoot(beta, 11n * 17n, w, 43n, n).gamma, 37n, n)).toBe(222415n);
  });
  it('Yeh 2008 (sets of periods): the lab’s collude() on A in Sports for {1, 3} and B in Business for {3, 5} gives k_{u,5} = 554616', () => {
    const S = yehFrom(1019n, 1031n, { u: 7n, v: 11n, w: 13n }, [0n, 17n, 19n, 23n, 29n, 31n], 3n);
    const a: Subscriber = { name: 'A', cls: 'u', lambda: [1, 3], s: privateInfo(S, 'u', [1, 3]) };
    const b: Subscriber = { name: 'B', cls: 'v', lambda: [3, 5], s: privateInfo(S, 'v', [3, 5]) };
    const r = collude(S.pub, a, b);
    expect(r.relationHolds && r.rootHolds).toBe(true);
    expect(r.key).toBe(554616n);
    expect(authorityKey(S, 'u', 5)).toBe(554616n);
    expect(der(S.pub, a, 'u', 5).ok).toBe(false);
    expect(der(S.pub, b, 'u', 3).ok).toBe(false);
  });
  it('FAIL-CLOSED: the root step refuses exponents that share a factor', () => {
    expect(() => eRoot(2n, 6n, 3n, 9n, 1050589n)).toThrow('gcd(e_u, g_t3) ≠ 1: the basic attack does not apply');
  });
});

describe('HMAC-SHA-256 and AES-256-GCM vectors (brief E)', () => {
  it('RFC 4231 test cases 6 and 7 (131-byte key: more than one block)', async () => {
    const key = new Uint8Array(131).fill(0xaa);
    const enc = new TextEncoder();
    expect(toHex(await hmacSha256(key, enc.encode('Test Using Larger Than Block-Size Key - Hash Key First')))).toBe('60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54');
    expect(toHex(await hmacSha256(key, enc.encode('This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.')))).toBe('9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2');
  });
  it('GCM specification Test Case 16 (AES-256, 60-byte plaintext, 20-byte AAD); a flipped tag bit is rejected', async () => {
    const K = fromHex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
    const P = fromHex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39');
    const A = fromHex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
    const IV = fromHex('cafebabefacedbaddecaf888');
    const C = await gcmEncrypt(K, IV, P, A);
    expect(toHex(C)).toBe('522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b');
    expect(toHex(await gcmDecrypt(K, IV, C, A))).toBe(toHex(P));
    const bad = C.slice();
    bad[bad.length - 1] ^= 1;
    await expect(gcmDecrypt(K, IV, bad, A)).rejects.toThrow(EdgeRejected);
  });
});

describe('Atallah et al.’s edge tokens (brief F)', () => {
  const fixed = () => abffFrom(SIX, SIX.names.map((_, i) => new Uint8Array(32).fill(i + 1)), SIX.names.map((_, i) => new Uint8Array(16).fill(0x10 + i)), () => new Uint8Array(12));
  it('fixture: t_Director, k_Payroll and y(Director → Finance) equal the brief author’s Python values', async () => {
    const s = await fixed();
    expect(toHex(s.t[DIRECTOR])).toBe('4eb33827c565d90dea3c1520e1b58f4d6f6eb0e696c272663adce2c02793d315');
    expect(toHex(s.k[PAYROLL])).toBe('70b30a7d8f1814f5f10563b2c4d3ec99521a962ac7053357ee12b27b0e5534cf');
    expect(toHex(s.pub.edges.get(edgeName(DIRECTOR, FINANCE))!)).toBe('00000000000000000000000012d721bd98f4c311471150a5f5130352876136a445c4636c8604c4790806a423fad9b2d6a9affef83f68996bd2f42c70d42fd70db70d0c02e1d61373bb119e87bbb8be3710d3a5e3e6e5eee515b90d06');
  });
  it('every class derives exactly its descendants’ keys by walking edges; upward has no edge', async () => {
    const s = await setupAbff(SIX, seededBytes(7));
    for (let i = 0; i < 6; i++) for (let j = 0; j < 6; j++) {
      const d = await deriveAbff(SIX, s.pub, i, s.t[i], s.k[i], j);
      const entitled = [[0, 1, 2, 3, 4, 5], [1, 3, 4], [2, 4, 5], [3], [4], [5]][i].includes(j);
      expect(d.ok && toHex(d.key) === toHex(s.k[j]), `${i}→${j}`).toBe(entitled);
    }
    const two = await deriveAbff(SIX, s.pub, DIRECTOR, s.t[DIRECTOR], s.k[DIRECTOR], LAB);
    expect(two.ok && two.steps.map((x) => x.to)).toEqual([RESEARCH, LAB]);
  });
  it('FAIL-CLOSED: a tampered edge value stops the derivation (invariant 5)', async () => {
    const s = await setupAbff(SIX, seededBytes(8));
    const edges = new Map(s.pub.edges);
    const y = edges.get(edgeName(RESEARCH, LAB))!.slice();
    y[20] ^= 0x01;
    edges.set(edgeName(RESEARCH, LAB), y);
    const d = await deriveAbff(SIX, { ...s.pub, edges }, DIRECTOR, s.t[DIRECTOR], s.k[DIRECTOR], LAB);
    expect(d.ok).toBe(false);
    if (!d.ok) {
      expect(d.reason).toBe('the edge value failed AES-GCM authentication');
      expect(d.steps).toHaveLength(1);
    }
  });
  it('the exhibit-02 coalition (Payroll + Lab) reaches nothing beyond its own classes, trying every t on every edge', async () => {
    const s = await setupAbff(SIX, seededBytes(9));
    const got = await reachable(s.pub, new Map([[PAYROLL, s.t[PAYROLL]], [LAB, s.t[LAB]]]));
    expect([...got.keys()].sort()).toEqual([PAYROLL, LAB]);
    const fin = await reachable(s.pub, new Map([[FINANCE, s.t[FINANCE]]]));
    expect([...fin.keys()].sort()).toEqual([FINANCE, PAYROLL, AUDIT]);
  });
});

describe('adding a class and revoking an edge (brief G)', () => {
  it('Akl–Taylor: adding Archive below Research changes the t of exactly Finance, Payroll, Audit and Lab', () => {
    const r = aklAddClass(SIX, FIG2_PRIMES, 'Archive', RESEARCH, 17n);
    expect(r.changed.map((i) => ORDER[i])).toEqual(['Finance', 'Payroll', 'Audit', 'Lab']);
    expect(r.reissued).toBe(5);
  });
  it('Akl–Taylor: revoking Finance → Audit changes only t_Finance (130 → 1430); with the same k0 Finance still derives Audit', () => {
    const r = seededBytes(10);
    const { n } = rsaModulus(256, r);
    const v = aklRevokeEdge(SIX, FIG2_PRIMES, FINANCE, AUDIT, n, 5n, r);
    expect(v.changed).toEqual([FINANCE]);
    expect(v.after[FINANCE]).toBe(1430n);
    expect(v.exponent).toBe(21n);
    expect(v.sameK0StillDerives).toBe(true);
    expect(v.newK0StillDerives).toBe(false);
    expect(v.reissuedWithNewK0).toBe(6);
  });
  it('Atallah et al.: adding a class adds one label and one edge and changes no existing key or secret', async () => {
    const s = await setupAbff(SIX, seededBytes(11));
    const r = await abffAddClass(s, 'Archive', RESEARCH, seededBytes(12));
    expect(r.keysChanged).toEqual([]);
    expect(r.secretsRedistributed).toBe(0);
    expect(r.publicChanged).toBe(2);
    const d = await deriveAbff(r.scheme.P, r.scheme.pub, DIRECTOR, r.scheme.t[DIRECTOR], r.scheme.k[DIRECTOR], 6);
    expect(d.ok && toHex(d.key)).toBe(toHex(r.scheme.k[6]));
  });
  it('Atallah et al.: revoking Finance → Audit relabels Audit only; Finance’s old material no longer reaches Audit’s key; Research still does', async () => {
    const s = await setupAbff(SIX, seededBytes(13));
    const r = await abffRevokeEdge(s, FINANCE, AUDIT, seededBytes(14));
    expect(r.relabelled).toEqual([AUDIT]);
    expect(r.keysChanged).toEqual([AUDIT]);
    expect(r.secretsRedistributed).toBe(0);
    expect(r.publicChanged).toBe(3); // Audit's label, the edge Research → Audit, the removed edge Finance → Audit
    expect(r.exMemberStillDerives).toBe(false);
    expect(r.othersStillDerive).toBe(true);
    expect(r.scheme.P).toEqual(withoutEdge(SIX, FINANCE, AUDIT));
  });
});

// Review of 2027-01-01, finding H1: revocation in key epochs, and an alternate route.
// Expected values by hand from the hierarchy: before the change Director, Finance,
// Research and Audit reach Audit; after deleting Finance → Audit only Finance loses it,
// because the Director still has Director → Research → Audit.
describe('review H1: epochs and alternate routes', () => {
  const ROUTES_FIN_AUDIT = [
    { before: true, after: true }, // Director, by Research
    { before: true, after: false }, // Finance
    { before: true, after: true }, // Research
    { before: false, after: false }, // Payroll
    { before: true, after: true }, // Audit itself
    { before: false, after: false }, // Lab
  ];
  it('review H1: deleting Finance → Audit removes only Finance’s route; the Director keeps Audit through Research (both schemes, walked)', async () => {
    const r = seededBytes(20);
    const { n } = rsaModulus(256, r);
    const a = aklRevokeEdge(SIX, FIG2_PRIMES, FINANCE, AUDIT, n, 5n, r);
    expect(a.routes).toEqual(ROUTES_FIN_AUDIT);
    expect(a.oldKeyHeld).toBe(true);
    const b = await abffRevokeEdge(await setupAbff(SIX, seededBytes(21)), FINANCE, AUDIT, seededBytes(22));
    expect(b.routes).toEqual(ROUTES_FIN_AUDIT);
  });
  it('review H1: deleting Director → Finance takes Finance and Payroll from the Director but not Audit (alternate path)', async () => {
    const s = await setupAbff(SIX, seededBytes(23));
    const b = await abffRevokeEdge(s, DIRECTOR, FINANCE, seededBytes(24));
    expect(b.routes[DIRECTOR]).toEqual({ before: true, after: false });
    expect(b.relabelled).toEqual([FINANCE, PAYROLL, AUDIT]);
    const get = async (to: number) => deriveAbff(b.scheme.P, b.scheme.pub, DIRECTOR, b.scheme.t[DIRECTOR], b.scheme.k[DIRECTOR], to);
    const audit = await get(AUDIT);
    expect(audit.ok && toHex(audit.key)).toBe(toHex(b.scheme.k[AUDIT]));
    expect(audit.ok && audit.steps.map((x) => x.from)).toEqual([DIRECTOR, RESEARCH]);
    expect((await get(FINANCE)).ok).toBe(false);
    expect((await get(PAYROLL)).ok).toBe(false);
  });
  it('review H1: old versus new ciphertext — the epoch-0 record opens with the key Finance kept, the epoch-1 record does not', async () => {
    const s = await setupAbff(SIX, seededBytes(25));
    const b = await abffRevokeEdge(s, FINANCE, AUDIT, seededBytes(26));
    const e = b.epochs;
    expect(toHex(e.key0)).toBe(toHex(s.k[AUDIT]));
    expect(toHex(e.key1)).toBe(toHex(b.scheme.k[AUDIT]));
    expect(toHex(e.key0)).not.toBe(toHex(e.key1));
    expect(e.held && toHex(e.held)).toBe(toHex(s.k[AUDIT]));
    expect(e.oldReadable).toBe(true);
    expect(e.newReadable).toBe(false);
    // Each record opens with its own epoch's key and only that one.
    expect(await opens([e.key1], e.record1, 1, e.plaintext1)).toBe(true);
    expect(await opens([e.key1], e.record0, 0, e.plaintext0)).toBe(false);
    expect(await opens([e.key0], e.record1, 1, e.plaintext1)).toBe(false);
    // A record checked under the wrong epoch's associated data is rejected too.
    expect(await opens([e.key0], e.record0, 1, e.plaintext0)).toBe(false);
  });
});

// Review of 2027-01-01, finding H2: malformed partial orders are refused before any t is assigned.
describe('review H2: malformed partial orders', () => {
  const bad: [string, { names: string[]; children: number[][] }][] = [
    ['a cycle', { names: ['A', 'B', 'C'], children: [[1], [2], [0]] }],
    ['a two-class cycle', { names: ['A', 'B'], children: [[1], [0]] }],
    ['a self-loop', { names: ['A', 'B'], children: [[0, 1], []] }],
    ['an edge to a class that does not exist', { names: ['A', 'B'], children: [[2], []] }],
    ['the same edge twice', { names: ['A', 'B'], children: [[1, 1], []] }],
    ['two classes with one name', { names: ['A', 'A'], children: [[1], []] }],
    ['a missing children list', { names: ['A', 'B'], children: [[1]] }],
    ['no classes', { names: [], children: [] }],
  ];
  it('review H2: cycles, self-loops, dangling and repeated edges and duplicate names are refused by every assignment', async () => {
    for (const [what, P] of bad) {
      expect(() => assertPoset(P), what).toThrow(MalformedPoset);
      expect(() => primeAssignment(P, P.names.map((_, i) => [2n, 3n, 5n][i])), what).toThrow(MalformedPoset);
      expect(() => canonicalAssignment(P, [P.names.map((_, i) => i)], [2n]), what).toThrow(MalformedPoset);
      await expect(abffFrom(P, P.names.map(() => new Uint8Array(32)), P.names.map(() => new Uint8Array(16)), () => new Uint8Array(12)), what).rejects.toThrow(MalformedPoset);
    }
    expect(() => primeAssignment({ names: ['A', 'B', 'C'], children: [[1], [2], [0]] }, [2n, 3n, 5n])).toThrow(/cycle/);
  });
  it('review H2: the lab’s own hierarchies are accepted, including a redundant but acyclic edge', () => {
    expect(() => assertPoset(SIX)).not.toThrow();
    expect(() => assertPoset(withClass(SIX, 'Archive', RESEARCH))).not.toThrow();
    expect(() => assertPoset(withoutEdge(SIX, FINANCE, AUDIT))).not.toThrow();
    expect(() => assertPoset({ names: ['A', 'B', 'C'], children: [[1, 2], [2], []] })).not.toThrow();
  });
});
