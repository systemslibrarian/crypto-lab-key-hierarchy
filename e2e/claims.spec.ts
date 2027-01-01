import { createDecipheriv, createHmac } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file recomputes every key with
 * its own BigInt square-and-multiply and extended Euclid, rebuilds the hierarchy and
 * the t assignments from the papers' definitions, redoes Ateniese et al.'s attack
 * from the published p and q, and re-derives every HMAC and AES-GCM step with
 * node:crypto.
 */

// ── Independent arithmetic ──────────────────────────────────────────────────
const big = (hex: string): bigint => BigInt(`0x${hex}`);
const md = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;
function xgcd(a: bigint, b: bigint): [bigint, bigint, bigint] {
  if (b === 0n) return [a, 1n, 0n];
  const [g, x, y] = xgcd(b, md(a, b));
  return [g, y, x - (a / b) * y];
}
const inv = (a: bigint, m: bigint): bigint => {
  const [g, x] = xgcd(md(a, m), m);
  if (g !== 1n) throw new Error('not invertible');
  return md(x, m);
};
function pw(b: bigint, e: bigint, m: bigint): bigint {
  let base = e < 0n ? inv(b, m) : md(b, m);
  let x = e < 0n ? -e : e;
  let r = 1n;
  while (x > 0n) {
    if (x & 1n) r = (r * base) % m;
    base = (base * base) % m;
    x >>= 1n;
  }
  return r;
}
const gcd = (a: bigint, b: bigint): bigint => (b === 0n ? a : gcd(b, a % b));
const bits = (x: bigint): number => x.toString(2).length;
const abbrev = (x: bigint): string => {
  const s = x.toString(16);
  return s.length <= 20 ? s : `${s.slice(0, 10)}…${s.slice(-6)}`;
};

// ── The hierarchy, from MacKinnon et al.'s figure, written out again ───────
// Director 0 above Finance 1 and Research 2; Finance above Payroll 3 and Audit 4; Research above Audit 4 and Lab 5.
const READS: Record<number, number[]> = { 0: [0, 1, 2, 3, 4, 5], 1: [1, 3, 4], 2: [2, 4, 5], 3: [3], 4: [4], 5: [5] };
const mayRead = (i: number, j: number, reads = READS): boolean => reads[i].includes(j);
const primeT = (primes: bigint[], reads = READS): bigint[] => primes.map((_, i) => primes.reduce((acc, p, j) => (mayRead(i, j, reads) ? acc : acc * p), 1n));
const PRIMES = [2n, 3n, 5n, 7n, 11n, 13n];

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}
const hmac = (key: Buffer, msg: Buffer): Buffer => createHmac('sha256', key).update(msg).digest();
function gcmOpen(key: Buffer, y: Buffer, aad: Buffer): Buffer {
  const d = createDecipheriv('aes-256-gcm', key, y.subarray(0, 12));
  d.setAAD(aad);
  d.setAuthTag(y.subarray(y.length - 16));
  return Buffer.concat([d.update(y.subarray(12, y.length - 16)), d.final()]);
}
const hb = (s: string): Buffer => Buffer.from(s, 'hex');

test.describe('displayed claims', () => {
  test('keys down, never up: every key and derivation recomputed with BigInt outside the page; upward refused', async ({ page }) => {
    await boot(page, 'dark');
    await expect(page.locator('#kd-out .verdict[data-verdict="derived"]')).toBeVisible({ timeout: 60_000 });
    type Data = { bits: number; M: string; k0: string; t: string[]; K: string[]; derivation: { from: number; to: number; exponent: string | null; key: string | null } };
    const d = await raw<Data>(page, 'kd-raw');
    const M = big(d.M);
    expect(bits(M)).toBe(2048);
    expect(d.bits).toBe(2048);
    expect(M % 2n).toBe(1n);
    expect(d.t).toEqual(primeT(PRIMES).map(String)); // MacKinnon et al. Fig. 2, from the primes
    d.t.forEach((t, i) => expect(big(d.K[i])).toBe(pw(big(d.k0), BigInt(t), M)));
    // Finance → Audit: 2730 / 130 = 21.
    expect(d.derivation).toMatchObject({ from: 1, to: 4, exponent: '21' });
    expect(big(d.derivation.key!)).toBe(pw(big(d.K[1]), 21n, M));
    expect(big(d.derivation.key!)).toBe(big(d.K[4]));
    await expect(page.locator('[data-field="kd-derived"]')).toHaveText(abbrev(big(d.K[4])));
    // Every cell of the matrix: derived exactly when divisible, and divisible exactly when the hierarchy allows.
    const cells = await page.locator('#kd-matrix tbody td').evaluateAll((tds) => tds.map((td) => (td as HTMLElement).dataset.derived === 'true'));
    expect(cells).toHaveLength(36);
    cells.forEach((derived, n) => {
      const i = Math.floor(n / 6);
      const j = n % 6;
      expect(derived, `${i}→${j}`).toBe(BigInt(d.t[j]) % BigInt(d.t[i]) === 0n);
      expect(derived, `${i}→${j}`).toBe(mayRead(i, j));
    });
    await expect(page.locator('#kd-matrix-out .verdict[data-verdict="matrix-exact"]')).toContainText('36 of 36');
    // Upward: Audit → Finance is refused, with the non-integer quotient named.
    await page.locator('#kd-from').selectOption('4');
    await page.locator('#kd-to').selectOption('1');
    await expect(page.locator('#kd-out .verdict[data-verdict="refused"]')).toBeVisible();
    await expect(page.locator('#kd-out')).toContainText('130 / 2730 is not a whole number');
    expect((await raw<Data>(page, 'kd-raw')).derivation.key).toBeNull();
    // No-op guard: re-selecting the same class keeps the verdict; changing the modulus size retires it.
    await page.locator('#kd-to').selectOption('1');
    await expect(page.locator('#kd-out .verdict[data-verdict="refused"]')).toBeVisible();
    await page.locator('#kd-bits').selectOption('1024');
    await expect(page.locator('#kd-out .evidence-retired')).toContainText('The modulus size changed to 1024 bits');
    await expect(page.locator('#kd-out .verdict')).toHaveCount(0);
  });

  test('the negative claim: every class check passes and Payroll + Lab compute the Director’s key', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Two classes, one key/);
    const fixture = page.locator('#tk-out');
    // 1. The fixture is what the page shows for Fig. 1, Payroll + Lab, target Director.
    await expect(page.locator('#tk-assign')).toHaveValue('fig1');
    await expect(page.locator('#tk-m-3')).toBeChecked();
    await expect(page.locator('#tk-m-5')).toBeChecked();
    await expect(page.locator('#tk-target')).toHaveValue('0');
    // 2. Every enforced check is green, none switched off, and the verdict reads success and failure at once.
    await expect(fixture.locator('.verdict[data-verdict="all-checks-passed-key-exposed"]')).toHaveText(/EVERY CLASS CHECK PASSED — AND THE DIRECTOR’S KEY FELL TO TWO LEAVES/, { timeout: 60_000 });
    await expect(fixture.locator('#tk-checks [data-check]')).toHaveCount(6);
    await expect(fixture.locator('#tk-checks [data-ok="false"]')).toHaveCount(0);
    await expect(fixture.locator('#tk-checks [data-enforced="false"]')).toHaveCount(0);
    // 3. The limitation is on screen in this state.
    const claim = fixture.locator('[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('Passing every single-class check — each class derives exactly the classes below it — does not make an Akl–Taylor assignment collusion-resistant.');
    // The arithmetic, re-derived: t = 1, 2, 3, 4, 6, 9; (−2)·4 + 1·9 = 1; K_Payroll^−2 · K_Lab = k0.
    type Data = { assignment: string; M: string; k0: string; t: string[]; K: string[]; members: number[]; target: number; attack: { g: string; coeffs: string[]; kg: string; key: string | null } };
    const d = await raw<Data>(page, 'tk-raw');
    const M = big(d.M);
    const k0 = big(d.k0);
    expect(d.t).toEqual(['1', '2', '3', '4', '6', '9']);
    d.t.forEach((t, i) => expect(big(d.K[i])).toBe(pw(k0, BigInt(t), M)));
    expect(d.members).toEqual([3, 5]);
    const c = d.attack.coeffs.map(BigInt);
    expect(c[0] * 4n + c[1] * 9n).toBe(1n);
    const kg = (pw(big(d.K[3]), c[0], M) * pw(big(d.K[5]), c[1], M)) % M;
    expect(kg).toBe(k0);
    expect(big(d.attack.key!)).toBe(big(d.K[0]));
    for (const cls of [3, 5]) expect(mayRead(cls, 0)).toBe(false);
    await expect(page.locator('[data-field="tk-key"]')).toHaveText(abbrev(k0));
  });

  test('two classes, one key: the grid re-derived — Fig. 1 falls in 11 of 29, the primes and the canonical assignment in none', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Two classes, one key/);
    await expect(page.locator('#tk-out .verdict')).toBeVisible({ timeout: 60_000 });
    const canonical = ['1', '30', '8', '180', '120', '72']; // MacKinnon et al. Fig. 3
    for (const [id, want, t] of [['fig1', 11, ['1', '2', '3', '4', '6', '9']], ['fig2', 0, primeT(PRIMES).map(String)], ['fig3', 0, canonical]] as const) {
      await page.locator('#tk-assign').selectOption(id);
      await page.locator('#tk-grid-run').click();
      await expect(page.locator('#tk-grid tbody tr')).toHaveCount(29);
      type Grid = { t: string[]; M: string; K: string[]; cells: { a: number; b: number; target: number; g: string; exposed: boolean }[] };
      const d = await raw<Grid>(page, 'tk-grid-raw');
      expect(d.t).toEqual([...t]);
      let n = 0;
      for (const cell of d.cells) {
        expect(mayRead(cell.a, cell.target) || mayRead(cell.b, cell.target)).toBe(false);
        const g = gcd(BigInt(d.t[cell.a]), BigInt(d.t[cell.b]));
        expect(BigInt(cell.g)).toBe(g);
        expect(cell.exposed, `${id} ${cell.a}+${cell.b}→${cell.target}`).toBe(BigInt(d.t[cell.target]) % g === 0n);
        n += Number(cell.exposed);
      }
      expect(n).toBe(want);
      await expect(page.locator('#tk-grid td[data-exposed="true"]')).toHaveCount(want);
    }
    // Under the primes, the same coalition stops at k0^330 (gcd(4290, 2310) = 2·3·5·11).
    await page.locator('#tk-assign').selectOption('fig2');
    await expect(page.locator('#tk-out .evidence-retired')).toContainText('The assignment, the coalition or the target changed');
    await page.locator('#tk-run').click();
    await expect(page.locator('#tk-out .verdict[data-verdict="stopped"]')).toContainText('COALITION STOPPED AT k0^330');
    const d = await raw<{ k0: string; M: string; attack: { kg: string; key: string | null } }>(page, 'tk-raw');
    expect(big(d.attack.kg)).toBe(pw(big(d.k0), 330n, big(d.M)));
    expect(d.attack.key).toBeNull();
    await expect(page.locator('#tk-out [data-claim="negative"]')).toHaveCount(0);
  });

  test('FAIL-CLOSED: a one-class coalition and a member who may read the target are refused; a re-picked target keeps the result', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Two classes, one key/);
    await expect(page.locator('#tk-out .verdict')).toBeVisible({ timeout: 60_000 });
    await page.locator('#tk-target').selectOption('0');
    await expect(page.locator('#tk-out .evidence-retired')).toHaveCount(0);
    await page.locator('#tk-m-5').uncheck();
    await page.locator('#tk-run').click();
    await expect(page.locator('#tk-out .verdict[data-verdict="coalition-refused"]')).toContainText('A coalition needs at least two classes.');
    await page.locator('#tk-m-1').check();
    await page.locator('#tk-target').selectOption('4');
    await page.locator('#tk-run').click();
    await expect(page.locator('#tk-out .verdict[data-verdict="coalition-refused"]')).toContainText('Not a collusion: Finance may derive Audit’s key on its own.');
  });

  test('keys that expire: Ateniese et al.’s attack re-derived from the published p and q', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Keys that expire/);
    await expect(page.locator('#te-checks [data-check]')).toHaveCount(2, { timeout: 60_000 });
    await expect(page.locator('#te-checks [data-ok="false"]')).toHaveCount(0);
    await page.locator('#te-run').click();
    await expect(page.locator('#te-out .verdict[data-verdict="collusion-derived"]')).toContainText('BOTH SUBSCRIBERS’ CHECKS PASSED — AND TOGETHER THEY DERIVED SPORTS, WEEK 3');
    type Data = { p: string; q: string; n: string; k0: string; e: Record<'u' | 'v' | 'w', string>; g: string[]; alice: { lambda: number[]; s: string }; bob: { lambda: number[]; s: string }; beta: string; alpha: string; a: string; b: string; gamma: string; key: string; authorityKey: string };
    const d = await raw<Data>(page, 'te-raw');
    const p = big(d.p);
    const q = big(d.q);
    const n = p * q;
    expect(n).toBe(big(d.n));
    const phi = (p - 1n) * (q - 1n);
    const e = { u: BigInt(d.e.u), v: BigInt(d.e.v), w: BigInt(d.e.w) };
    const g = [0n, ...d.g.map(BigInt)];
    const dd = { u: inv(e.u, phi), v: inv(e.v, phi), w: inv(e.w, phi) };
    const h = g.map((x, t) => (t === 0 ? 0n : inv(x, phi)));
    // The authority's side, from Ateniese et al.'s Fig. 3: k_c = k0^{Π_{x∈A_c} d_x}.
    const kU = pw(big(d.k0), md(dd.u * dd.w, phi), n);
    const kV = pw(big(d.k0), md(dd.v * dd.w, phi), n);
    expect(big(d.alice.s)).toBe(pw(kU, md(h[1] * h[2], phi), n));
    expect(big(d.bob.s)).toBe(pw(kV, md(h[2] * h[3], phi), n));
    const truth = pw(kU, h[3], n);
    expect(big(d.authorityKey)).toBe(truth);
    // The coalition's side, from public values and the two secrets only.
    const beta = pw(big(d.alice.s), g[1], n);
    expect(big(d.beta)).toBe(beta);
    const alpha = pw(big(d.bob.s), e.v, n);
    expect(big(d.alpha)).toBe(alpha);
    expect(pw(beta, e.u, n)).toBe(pw(alpha, g[3], n));
    const [one, a, b] = xgcd(e.u, g[3]);
    expect(one).toBe(1n);
    expect(BigInt(d.a) * e.u + BigInt(d.b) * g[3]).toBe(1n);
    const gamma = (pw(beta, b, n) * pw(alpha, a, n)) % n;
    expect(big(d.gamma)).toBe(gamma);
    expect(pw(gamma, e.u, n)).toBe(alpha);
    expect(pw(gamma, g[2], n)).toBe(truth);
    expect(big(d.key)).toBe(truth);
    expect(d.alice.lambda).toEqual([1, 2]);
    expect(d.bob.lambda).toEqual([2, 3]);
  });

  test('edge tokens: every HMAC and AES-GCM step re-derived with node:crypto; a tampered edge is rejected', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Edge tokens/);
    await expect(page.locator('#et-out .verdict[data-verdict="derived"]')).toBeVisible({ timeout: 60_000 });
    type Data = { S: string[]; labels: string[]; t: string[]; k: string[]; edges: Record<string, string>; derivation: { from: number; to: number; ok: boolean; steps: { from: number; to: number; r: string; t: string; k: string }[] } };
    const d = await raw<Data>(page, 'et-raw');
    for (let i = 0; i < 6; i++) {
      expect(hmac(hb(d.S[i]), Buffer.concat([Buffer.from([0]), hb(d.labels[i])])).toString('hex')).toBe(d.t[i]);
      expect(hmac(hb(d.S[i]), Buffer.concat([Buffer.from([1]), hb(d.labels[i])])).toString('hex')).toBe(d.k[i]);
    }
    const hasse = [[0, 1], [0, 2], [1, 3], [1, 4], [2, 4], [2, 5]];
    expect(Object.keys(d.edges).sort()).toEqual(hasse.map(([i, j]) => `${i}>${j}`).sort());
    for (const [i, j] of hasse) {
      const r = hmac(hb(d.t[i]), hb(d.labels[j]));
      const y = hb(d.edges[`${i}>${j}`]);
      expect(y).toHaveLength(12 + 64 + 16);
      expect(gcmOpen(r, y, Buffer.concat([hb(d.labels[i]), hb(d.labels[j])])).toString('hex')).toBe(d.t[j] + d.k[j]);
    }
    expect(d.derivation.steps.map((s) => [s.from, s.to])).toEqual([[0, 2], [2, 5]]);
    for (const s of d.derivation.steps) expect(s.r).toBe(hmac(hb(d.t[s.from]), hb(d.labels[s.to])).toString('hex'));
    expect(d.derivation.steps.at(-1)!.k).toBe(d.k[5]);
    // Exhibit 02's coalition reaches nothing here.
    await expect(page.locator('#et-coalition .verdict[data-verdict="coalition-contained"]')).toBeVisible();
    // Flip one bit of Research → Lab: the page rejects it, and so does node:crypto.
    await page.locator('#et-tamper').check();
    await expect(page.locator('#et-out .verdict[data-verdict="rejected"]')).toContainText('the edge value failed AES-GCM authentication');
    const t2 = await raw<Data>(page, 'et-raw');
    const y = hb(t2.edges['2>5']);
    const x = hb(d.edges['2>5']);
    expect(y.reduce((n, byte, i) => n + ((byte ^ x[i]).toString(2).match(/1/g)?.length ?? 0), 0)).toBe(1);
    expect(() => gcmOpen(hmac(hb(d.t[2]), hb(d.labels[5])), y, Buffer.concat([hb(d.labels[2]), hb(d.labels[5])]))).toThrow();
    expect(t2.derivation.ok).toBe(false);
  });

  test('adding and revoking: the new t recomputed and the revocation outcome repeated outside the page', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Adding and revoking/);
    await expect(page.locator('#dy-table')).toBeVisible({ timeout: 60_000 });
    type Rev = { op: string; akl: { before: string[]; after: string[]; changed: number[]; exponent: string | null; sameK0StillDerives: boolean; newK0StillDerives: boolean }; abff: { keysChanged: number[]; relabelled: number[]; secretsRedistributed: number; publicChanged: number; exMemberStillDerives: boolean; othersStillDerive: boolean } };
    const r = await raw<Rev>(page, 'dy-raw');
    expect(r.op).toBe('revoke');
    const after = primeT(PRIMES, { ...READS, 0: [0, 1, 2, 3, 4, 5], 1: [1, 3] });
    expect(r.akl.before).toEqual(primeT(PRIMES).map(String));
    expect(r.akl.after).toEqual(after.map(String));
    expect(r.akl.changed).toEqual(after.map((_t, i) => i).filter((i) => after[i] !== primeT(PRIMES)[i]));
    expect(r.akl.changed).toEqual([1]);
    // Finance's OLD t still divides Audit's t, so with the same k0 its old key still derives Audit's.
    expect(after[4] % primeT(PRIMES)[1]).toBe(0n);
    expect(r.akl.exponent).toBe(String(after[4] / primeT(PRIMES)[1]));
    expect(r.akl.sameK0StillDerives).toBe(true);
    expect(r.akl.newK0StillDerives).toBe(false);
    expect(r.abff).toEqual({ keysChanged: [4], relabelled: [4], secretsRedistributed: 0, publicChanged: 3, exMemberStillDerives: false, othersStillDerive: true });
    await expect(page.locator('[data-verdict="akl-ex-member"]')).toContainText('YES with the same k0');
    // Adding Archive below Research (prime 17).
    await page.locator('#dy-op').selectOption('add');
    await expect(page.locator('#dy-out .evidence-retired')).toBeVisible();
    await page.locator('#dy-run').click();
    await expect.poll(async () => (await raw<{ op: string }>(page, 'dy-raw')).op).toBe('add');
    type Add = { akl: { after: string[]; changed: number[]; reissued: number }; abff: { keysChanged: number[]; secretsRedistributed: number; publicChanged: number; S: string[]; labels: string[]; edges: Record<string, string> } };
    const a = await raw<Add>(page, 'dy-raw');
    const reads7: Record<number, number[]> = { 0: [0, 1, 2, 3, 4, 5, 6], 1: [1, 3, 4], 2: [2, 4, 5, 6], 3: [3], 4: [4], 5: [5], 6: [6] };
    const t7 = primeT([...PRIMES, 17n], reads7);
    expect(a.akl.after).toEqual(t7.map(String));
    expect(a.akl.changed).toEqual([1, 3, 4, 5]);
    expect(a.abff).toMatchObject({ keysChanged: [], secretsRedistributed: 0, publicChanged: 2 });
    // The new edge Research → Archive opens with Research's t, recomputed here from the published secrets.
    const tOf = (i: number): Buffer => hmac(hb(a.abff.S[i]), Buffer.concat([Buffer.from([0]), hb(a.abff.labels[i])]));
    const kOf = (i: number): Buffer => hmac(hb(a.abff.S[i]), Buffer.concat([Buffer.from([1]), hb(a.abff.labels[i])]));
    const opened = gcmOpen(hmac(tOf(2), hb(a.abff.labels[6])), hb(a.abff.edges['2>6']), Buffer.concat([hb(a.abff.labels[2]), hb(a.abff.labels[6])]));
    expect(opened.toString('hex')).toBe(Buffer.concat([tOf(6), kOf(6)]).toString('hex'));
  });

  test('review H1: key epochs and routes after revoking Finance → Audit — both records re-opened with node:crypto, routes from the hierarchy', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Adding and revoking/);
    await expect(page.locator('#dy-table')).toBeVisible({ timeout: 60_000 });
    type Ep = { routes: { akl: { before: boolean; after: boolean }[]; abff: { before: boolean; after: boolean }[] }; epochs: { aklOldKeyHeld: boolean; S_Audit: string; labelBefore: string; labelAfter: string; key0: string; key1: string; held: string | null; record0: string; record1: string; plaintext0: string; plaintext1: string; oldReadable: boolean; newReadable: boolean } };
    const r = await raw<Ep>(page, 'dy-raw');
    // Routes, from the hierarchy written out in this file: who may read Audit before and after.
    const AFTER = { ...READS, 0: [0, 1, 2, 3, 4, 5], 1: [1, 3] };
    const expected = [0, 1, 2, 3, 4, 5].map((c) => ({ before: mayRead(c, 4), after: mayRead(c, 4, AFTER) }));
    expect(expected.filter((x) => x.before && !x.after).length).toBe(1);
    expect(r.routes.akl).toEqual(expected);
    expect(r.routes.abff).toEqual(expected);
    for (const f of ['akl-routes', 'abff-routes']) {
      await expect(page.locator(`[data-field="${f}"]`)).toContainText('Lost: Finance.');
      await expect(page.locator(`[data-field="${f}"]`)).toContainText('Director (by the other route, Director → Research → Audit)');
    }
    // Epoch keys: k = HMAC-SHA-256(S, 0x01 ‖ ℓ) with Audit's label before and after.
    const e = r.epochs;
    const k0 = hmac(hb(e.S_Audit), Buffer.concat([Buffer.from([1]), hb(e.labelBefore)]));
    const k1 = hmac(hb(e.S_Audit), Buffer.concat([Buffer.from([1]), hb(e.labelAfter)]));
    expect(e.key0).toBe(k0.toString('hex'));
    expect(e.key1).toBe(k1.toString('hex'));
    expect(e.key0).not.toBe(e.key1);
    expect(e.held).toBe(e.key0);
    const open = (key: Buffer, rec: string, epoch: number): string => gcmOpen(key, hb(rec), Buffer.from(`epoch ${epoch}`)).toString('utf8');
    expect(open(k0, e.record0, 0)).toBe(e.plaintext0);
    expect(open(k1, e.record1, 1)).toBe(e.plaintext1);
    expect(() => open(k0, e.record1, 1)).toThrow();
    expect(e.oldReadable).toBe(true);
    expect(e.newReadable).toBe(false);
    expect(e.aklOldKeyHeld).toBe(true);
    await expect(page.locator('[data-verdict="abff-epoch-old"]')).toContainText('epoch-0 record: opens with the Audit key Finance kept');
    await expect(page.locator('[data-verdict="abff-epoch-new"]')).toContainText('epoch-1 record: does not open');
    await expect(page.locator('[data-verdict="akl-epoch-old"]')).toContainText('old data stays readable');
    await expect(page.locator('[data-verdict="akl-epoch-new"]')).toContainText('new k0: epoch-1 data unreadable');
    const note = page.locator('#dy-epochs');
    await expect(note).toBeVisible();
    await expect(note).toContainText('Nothing is erased');
    await expect(note).toContainText('Deleting an edge is not removing a person');
    await expect(note).toContainText('the Director still reaches Audit through Research');
  });

  test('review H2 and H3: direction, condition (b), the grid and security kept apart; every borrowed scheme attributed and the encodings marked as this lab’s', async ({ page }) => {
    await boot(page, 'dark');
    // Attribution checked against the originals (Akl–Taylor 1983 §3.2 and Appendix A; Yeh 2005, 2008).
    await expect(page.locator('#panel-keys .panel-intro')).toContainText('Akl and Taylor’s 1983 answer (ACM TOCS, §3.2)');
    await expect(page.locator('#panel-keys')).toContainText('Akl and Taylor’s own prime assignment, their eq. (2) and Fig. 2');
    await expect(page.locator('body')).not.toContainText('not read for this lab');
    await expect(page.locator('body')).not.toContainText('as MacKinnon et al. (1985) restate it');
    await openTab(page, /Two classes, one key/);
    const collusion = page.locator('#panel-collusion');
    await expect(collusion.locator('.panel-intro')).toContainText('Akl and Taylor (1983) showed it themselves');
    await expect(collusion.locator('.panel-intro')).toContainText('Their Proposition 2 says exactly when a group can');
    await expect(collusion).toContainText('Fig. 1 is Akl and Taylor’s ad hoc assignment (t = 1, 2, 3, 4, 6, 9) and its break');
    await expect(collusion).toContainText('which their Proposition 3 shows no coalition can break this way');
    await expect(collusion).toContainText('MacKinnon, Taylor, Meijer and Akl (1985) reprint both figures; Fig. 3 is their canonical assignment');
    await expect(collusion).not.toContainText('MacKinnon, Taylor, Meijer and Akl (1985) showed');
    await expect(page.locator('#tk-assign')).toContainText('Ad hoc (Akl–Taylor, Fig. 1)');
    await expect(page.locator('#tk-assign')).toContainText('Canonical (MacKinnon et al., Fig. 3)');
    const kinds = page.locator('#tk-kinds');
    await expect(kinds).toBeVisible();
    await expect(kinds.locator('dt')).toHaveText(['Direction (divisibility)', 'Condition (b) (a gcd test)', 'The pair grid (an observation)', 'Security (assumed, not shown)']);
    await expect(kinds).toContainText('refuses one before it assigns any t');
    await expect(kinds).toContainText('Akl and Taylor’s Proposition 2, written by MacKinnon et al. as condition (b)');
    await expect(kinds).toContainText('not a security proof');
    // H2: the assumption is exactly Appendix A's belief — no more, no less.
    await expect(kinds).toContainText('Akl and Taylor’s Appendix A rests on one belief: that taking r-th roots modulo M, for any whole r > 1, is as hard as factoring M');
    await expect(kinds).toContainText('p and q random, secret and destroyed');
    await expect(kinds).toContainText('No proof is run on this page.');
    await expect(kinds).not.toContainText('g-th roots modulo M are hard');
    await openTab(page, /Keys that expire/);
    await expect(page.locator('#panel-expire')).toContainText('The scheme is Yeh’s (CIKM 2005, §2), built as Ateniese et al. restate it in their Fig. 3 and checked against Yeh’s own text');
    await expect(page.locator('#panel-expire')).toContainText('Yeh’s 2008 journal version gives each subscriber a set of weeks instead of an interval, with the same formulas; the same attack applies.');
    await openTab(page, /Edge tokens/);
    await expect(page.locator('#panel-edges')).toContainText('are this lab’s concrete choices, not the paper’s text');
  });
});
