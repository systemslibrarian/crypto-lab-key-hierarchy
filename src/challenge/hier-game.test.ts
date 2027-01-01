import { describe, expect, it, vi } from 'vitest';
import { CASES, CLOSED_MESSAGE, COLLUDE_MESSAGE, createHierGame, deal, EXERCISES, FIRST_MESSAGE, MODULUS_BITS, ONCE_MESSAGE, RETURN_MESSAGE, SMALL_PRIMES, type ExerciseId, type HierView } from './hier-game';
import { control, worked } from './strategies';
import { bitLength } from '../hier/bigmath';
import { seededBytes } from '../testing/seeded';

async function play(id: ExerciseId, strategy: typeof worked, seed: number): Promise<boolean> {
  const game = await createHierGame(id, seededBytes(seed));
  return (await game.finish(await strategy(game.oracles as never))).won;
}

/** The gcd of the two members' t divides the target's t: written here from the view alone. */
const gcdDivides = (v: HierView): boolean => {
  const g = (a: number, b: number): number => (b === 0 ? a : g(b, a % b));
  const [a, b] = Object.keys(v.coalition);
  return v.t[v.target] % g(v.t[a], v.t[b]) === 0;
};

describe('The coalition Challenge', () => {
  it('the worked program wins exactly as predicted: ad-hoc always, akl-taylor never, ad-hoc-any exactly when the gcd divides', async () => {
    for (const seed of [1, 2, 3]) {
      expect(await play('ad-hoc', worked, seed)).toBe(true);
      expect(await play('akl-taylor', worked, seed)).toBe(false);
    }
    let divides = 0;
    for (let seed = 1; seed <= 16; seed++) {
      const { view } = deal('ad-hoc-any', seededBytes(seed));
      const d = gcdDivides(view);
      divides += Number(d);
      expect(await play('ad-hoc-any', worked, seed), `seed ${seed}`).toBe(d);
    }
    // Both branches occurred among the 16 seeded games.
    expect(divides).toBeGreaterThan(0);
    expect(divides).toBeLessThan(16);
  });

  it('the 29 cases and the 54 primes below 256', () => {
    expect(CASES).toHaveLength(29);
    expect(SMALL_PRIMES.slice(0, 6)).toEqual([2, 3, 5, 7, 11, 13]);
    expect(SMALL_PRIMES).toHaveLength(54);
  });

  it('the control — a member’s own key — never wins', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const seed of [4, 5]) expect(await play(id, control, seed), id).toBe(false);
  });

  it('the view: a 1024-bit modulus, every t, exactly two members that may not read the target, no k0', () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
      const v = deal(id, seededBytes(6)).view;
      expect(bitLength(BigInt(v.M))).toBe(MODULUS_BITS);
      expect(v.classes).toEqual(['Director', 'Finance', 'Research', 'Payroll', 'Audit', 'Lab']);
      expect(Object.values(v.t).every((t) => Number.isSafeInteger(t) && t >= 1)).toBe(true);
      const members = Object.keys(v.coalition);
      expect(members).toHaveLength(2);
      for (const m of members) expect(v.below[m]).not.toContain(v.target);
      for (const k of Object.values(v.coalition)) expect(BigInt(k) < BigInt(v.M)).toBe(true);
      expect(JSON.stringify(v)).not.toMatch(/k0/);
    }
    // Under the primes the gcd of the coalition never divides the target's t (12 seeded games).
    for (let seed = 1; seed <= 12; seed++) expect(gcdDivides(deal('akl-taylor', seededBytes(seed)).view), `seed ${seed}`).toBe(false);
    const a = deal('ad-hoc', seededBytes(7)).view;
    expect(Object.keys(a.coalition)).toEqual(['Payroll', 'Lab']);
    expect(a.target).toBe('Director');
    expect(a.t.Director).toBe(1);
    expect(a.t.Payroll * a.t.Lab).toBe(a.t.Audit ** 2);
  });

  it('fails closed: arguments to collude, a second call, an answer first, a malformed answer, sticky failure', async () => {
    for (const bad of [1, [1], 'x', { a: 1 }, null]) {
      const g = await createHierGame('ad-hoc', seededBytes(1));
      await expect(g.oracles.collude(bad)).rejects.toThrow(COLLUDE_MESSAGE);
      await expect(g.oracles.collude([])).rejects.toThrow(COLLUDE_MESSAGE);
    }
    const ok = await createHierGame('ad-hoc', seededBytes(1));
    await expect(ok.oracles.collude(undefined)).resolves.toBeTruthy();
    const twice = await createHierGame('akl-taylor', seededBytes(1));
    await twice.oracles.collude([]);
    await expect(twice.oracles.collude([])).rejects.toThrow(ONCE_MESSAGE);
    await expect(twice.finish({ key: '1' })).rejects.toThrow(ONCE_MESSAGE);
    const early = await createHierGame('ad-hoc-any', seededBytes(1));
    await expect(early.finish({ key: '1' })).rejects.toThrow(FIRST_MESSAGE);
    const M = deal('ad-hoc', seededBytes(1)).view.M;
    for (const bad of [{ key: 1 }, { key: '-1' }, { key: '01' }, { key: '1.5' }, { key: M }, { key: '' }, { k: '1' }, { key: '1', y: 2 }, null, '5']) {
      const g = await createHierGame('ad-hoc', seededBytes(1));
      await g.oracles.collude([]);
      await expect(g.finish(bad as never)).rejects.toThrow(RETURN_MESSAGE);
    }
    const done = await createHierGame('ad-hoc', seededBytes(1));
    await done.oracles.collude([]);
    await done.finish({ key: '0' });
    await expect(done.oracles.collude([])).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('each game draws from crypto.getRandomValues by default, and a fresh game is a fresh modulus', async () => {
    const spy = vi.spyOn(crypto, 'getRandomValues');
    const a = await createHierGame('ad-hoc');
    expect(spy).toHaveBeenCalled();
    spy.mockRestore();
    const b = await createHierGame('ad-hoc');
    const va = (await a.oracles.collude([])) as unknown as HierView;
    const vb = (await b.oracles.collude([])) as unknown as HierView;
    expect(va.M).not.toBe(vb.M);
    await expect(createHierGame('nope' as ExerciseId)).rejects.toThrow('Unknown construction');
  });
});
