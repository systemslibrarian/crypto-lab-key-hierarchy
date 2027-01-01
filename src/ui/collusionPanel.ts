/**
 * Exhibit 02 — Two classes, one key. Three assignments for the same poset: Akl and
 * Taylor's ad hoc and prime assignments (their Figs. 1 and 2) and MacKinnon et al.'s
 * canonical one (their Fig. 3), every single-class check, and a coalition attacking a key
 * by the gcd route. The §4.1d fixture: Fig. 1, Payroll + Lab, target Director.
 */
import { classChecks, conditionB, freshAklKeys, type AklKeys } from '../hier/akl';
import { coalitionAttack, pairGrid, type CoalitionResult } from '../hier/collusion';
import { ASSIGNMENTS, descendants, SIX, type AssignmentId } from '../hier/poset';
import { DEFAULT_RANDOM } from '../rng';
import { checkList, type CheckRow } from './checks';
import { hasse, type Mark } from './graph';
import { control, evidenceRetired, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { bigCode, hx, list, nameOf } from './fmt';
import { getModulus, onModulusChange } from './store';

export const NEGATIVE_CLAIM =
  'Passing every single-class check — each class derives exactly the classes below it — does not make an Akl–Taylor assignment collusion-resistant. On Akl and Taylor’s own Fig. 1 assignment, Payroll and Lab together compute the Director’s key, and with it every key in the hierarchy.';

const COUNT = ['NO', 'ONE', 'TWO', 'THREE', 'FOUR', 'FIVE', 'SIX'];

/** One row per class: its six derivation attempts, run and compared with the authority's keys. */
export function classRows(keys: AklKeys): CheckRow[] {
  const checks = classChecks(SIX, keys);
  return SIX.names.map((n, i) => {
    const mine = checks.filter((c) => c.from === i);
    const reach = [...descendants(SIX, i)].sort((a, b) => a - b).map(nameOf);
    return {
      key: `class-${i}`,
      ok: mine.every((c) => c.ok),
      enforced: true,
      text: `${n} derives exactly ${list(reach)} — ${mine.filter((c) => c.ok).length} of 6 attempts as the hierarchy says`,
    };
  });
}

export function renderCollusionPanel(root: HTMLElement): void {
  const assign = select('tk-assign', (Object.keys(ASSIGNMENTS) as AssignmentId[]).map((id) => [id, ASSIGNMENTS[id].label]), 'fig1');
  const boxes = SIX.names.map((_n, i) => h('input', { type: 'checkbox', id: `tk-m-${i}`, checked: i === 3 || i === 5 }) as HTMLInputElement);
  const target = select('tk-target', SIX.names.map((n, i) => [String(i), n]), '0');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'tk-run' }, 'Pool the keys');
  const gridRun = h('button', { type: 'button', class: 'btn btn-ghost', id: 'tk-grid-run' }, 'Attack every pair');
  const diagram = h('div', { class: 'hasse-wrap', id: 'tk-diagram' });
  const out = h('div', { id: 'tk-out', class: 'output', 'aria-live': 'polite' });
  const grid = h('div', { id: 'tk-grid-out' });
  let keys: AklKeys | null = null;
  let snapshot = '';

  const members = (): number[] => boxes.map((b, i) => (b.checked ? i : -1)).filter((i) => i >= 0);
  const state = (): string => `${assign.value}|${members().join(',')}|${target.value}`;

  function drawDiagram(): void {
    const t = ASSIGNMENTS[assign.value as AssignmentId].t();
    const marks = new Map<number, Mark>(members().map((i) => [i, 'member']));
    if (!marks.has(Number(target.value))) marks.set(Number(target.value), 'want');
    diagram.replaceChildren(hasse(SIX, (i) => `t = ${t[i]}`, marks, ASSIGNMENTS[assign.value as AssignmentId].label));
  }

  function attackView(r: CoalitionResult, k: AklKeys, ms: number[], z: number): HTMLElement[] {
    if (r.kind === 'refused') {
      const v = verdict('fail', `REFUSED — ${r.reason}`);
      v.setAttribute('data-verdict', 'coalition-refused');
      return [v];
    }
    const eq = ms.map((m, idx) => `(${r.coeffs[idx]})·${k.t[m]}`).join(' + ');
    const exposed = r.key !== null && r.key === k.K[z];
    return [
      h('div', { class: 'eq-line' },
        h('span', { class: 'trace-tag' }, 'STEP 1 — EXTENDED EUCLID ON THE PUBLIC t'),
        h('p', { class: 'eq-derivation', 'data-field': 'bezout' }, `${eq} = ${r.g} = gcd(${ms.map((m) => k.t[m]).join(', ')})`)),
      h('div', { class: 'eq-line' },
        h('span', { class: 'trace-tag' }, 'STEP 2 — MULTIPLY THE COALITION’S KEYS'),
        h('p', {}, `${ms.map((m, idx) => `K_${nameOf(m)}^(${r.coeffs[idx]})`).join(' · ')} = k0^${r.g} mod M (a negative power is an inverse):`),
        h('p', { class: 'eq-derivation' }, bigCode(r.kg, 'tk-kg'))),
      h('div', { class: 'eq-line' },
        h('span', { class: 'trace-tag' }, 'STEP 3 — DOES g DIVIDE THE TARGET’S t?'),
        r.divides
          ? h('p', {}, `t_${nameOf(z)} = ${k.t[z]} and ${k.t[z]} / ${r.g} = ${k.t[z] / r.g}: raise k0^${r.g} to that power → `, bigCode(r.key!, 'tk-key'), '. The authority’s key: ', bigCode(k.K[z], 'tk-authority'), exposed ? ' — the same number.' : ' — different.')
          : h('p', {}, `t_${nameOf(z)} = ${k.t[z]} is not a multiple of ${r.g}. The coalition holds k0^${r.g}; going on to ${nameOf(z)}’s key would mean taking a root modulo M.`)),
    ];
  }

  async function compute(): Promise<void> {
    const m = await getModulus();
    const id = assign.value as AssignmentId;
    if (!keys || keys.M !== m.n || keys.t.join() !== ASSIGNMENTS[id].t().join()) keys = freshAklKeys(m.n, ASSIGNMENTS[id].t(), DEFAULT_RANDOM);
    const k = keys;
    const ms = members();
    const z = Number(target.value);
    const rows = classRows(k);
    const r = coalitionAttack(SIX, { M: k.M, t: k.t, members: ms.map((c) => ({ cls: c, key: k.K[c] })), target: z });
    const allGreen = rows.every((x) => x.ok && x.enforced);
    const exposed = r.kind === 'attacked' && r.key !== null && r.key === k.K[z];
    const leaves = ms.every((c) => SIX.children[c].length === 0);
    const who = z === 0 ? 'THE DIRECTOR’S' : `${nameOf(z).toUpperCase()}’S`;
    let v: HTMLElement | null = null;
    if (r.kind === 'attacked') {
      v = exposed
        ? verdict('alarm', `${allGreen ? 'EVERY CLASS CHECK PASSED — AND ' : ''}${who} KEY FELL TO ${leaves ? `${COUNT[ms.length]} LEAVES` : 'A COALITION'}.`)
        : verdict('pass', `COALITION STOPPED AT k0^${r.g} — ${r.g} does not divide t_${nameOf(z)} = ${k.t[z]}.`);
      v.setAttribute('data-verdict', exposed ? (allGreen ? 'all-checks-passed-key-exposed' : 'key-exposed') : 'stopped');
    }
    const cb = conditionB(SIX, k.t);
    out.replaceChildren(
      h('h3', {}, 'Each class on its own'),
      checkList('tk-checks', rows, 'The single-class checks'),
      h('h3', {}, `The coalition: ${list(ms.map(nameOf)) || 'nobody'} against ${nameOf(z)}`),
      ...attackView(r, k, ms, z),
      ...(v ? [v] : []),
      exposed && allGreen ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What the single-class checks do NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',
      h('h3', {}, 'Why: the gcd condition (Akl–Taylor’s Proposition 2, MacKinnon et al.’s condition (b))'),
      h('p', {}, 'For each class, take the gcd of the t of every class that may NOT read it. If that gcd divides the class’s own t, a coalition of outsiders can reach its key. The condition is about groups, so no single-class check can see it.'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Condition (b) for every class', tabindex: '0' },
        h('table', { class: 'kat-table', id: 'tk-condb' },
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Class'), h('th', { scope: 'col' }, 't'), h('th', { scope: 'col' }, 'gcd of the outsiders’ t'), h('th', { scope: 'col' }, 'Condition (b)'))),
          h('tbody', {}, ...cb.map((c) => h('tr', { 'data-holds': String(c.holds) },
            h('th', { scope: 'row' }, nameOf(c.cls)), h('td', { class: 'num' }, String(k.t[c.cls])), h('td', { class: 'num' }, c.outsiders.length ? String(c.g) : '— (no outsiders)'),
            h('td', {}, c.holds ? 'holds: outsiders stop short' : 'fails: outsiders can reach it')))))),
      rawData('tk-raw', 'This coalition as data', {
        assignment: id,
        M: hx(k.M),
        k0: hx(k.k0),
        t: k.t.map(String),
        K: k.K.map(hx),
        members: ms,
        target: z,
        attack: r.kind === 'attacked' ? { g: String(r.g), coeffs: r.coeffs.map(String), kg: hx(r.kg), key: r.key === null ? null : hx(r.key) } : { refused: r.reason },
      }),
    );
    snapshot = state();
  }

  function retire(): void {
    drawDiagram();
    if (snapshot === state()) return; // no-op guard
    if (!snapshot) return;
    out.replaceChildren(evidenceRetired('The assignment, the coalition or the target changed. The result shown was for the old choice; press “Pool the keys” to attack again.'));
    snapshot = '';
  }

  async function runGrid(): Promise<void> {
    const m = await getModulus();
    const id = assign.value as AssignmentId;
    if (!keys || keys.M !== m.n || keys.t.join() !== ASSIGNMENTS[id].t().join()) keys = freshAklKeys(m.n, ASSIGNMENTS[id].t(), DEFAULT_RANDOM);
    const k = keys;
    const cells = pairGrid(SIX, k.M, k.t, k.K);
    const n = cells.filter((c) => c.exposed).length;
    const v = n > 0 ? verdict('alarm', `${n} OF ${cells.length} FORBIDDEN KEYS DERIVED by a pair of classes.`) : verdict('pass', `0 OF ${cells.length} — no pair reaches a key neither member may read.`);
    v.setAttribute('data-verdict', n > 0 ? 'grid-exposed' : 'grid-clean');
    grid.replaceChildren(
      h('h3', {}, `Every pair, every target: ${ASSIGNMENTS[id].label}`),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Every pair of classes against every target', tabindex: '0' },
        h('table', { class: 'kat-table compact', id: 'tk-grid' },
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Coalition'), h('th', { scope: 'col' }, 'Target'), h('th', { scope: 'col' }, 'gcd g'), h('th', { scope: 'col' }, 't_target'), h('th', { scope: 'col' }, 'Result'))),
          h('tbody', {}, ...cells.map((c) => h('tr', {},
            h('td', {}, `${nameOf(c.a)} + ${nameOf(c.b)}`), h('td', {}, nameOf(c.target)), h('td', { class: 'num' }, String(c.g)), h('td', { class: 'num' }, String(k.t[c.target])),
            h('td', { 'data-exposed': String(c.exposed) }, c.exposed ? '⚠ key derived' : '✓ stopped')))))),
      v,
      rawData('tk-grid-raw', 'The grid as data', { assignment: id, M: hx(k.M), t: k.t.map(String), K: k.K.map(hx), cells: cells.map((c) => ({ a: c.a, b: c.b, target: c.target, g: String(c.g), exposed: c.exposed })) }),
    );
  }

  assign.addEventListener('change', () => {
    grid.replaceChildren();
    retire();
  });
  for (const b of boxes) b.addEventListener('change', retire);
  target.addEventListener('change', retire);
  run.addEventListener('click', () => void compute());
  gridRun.addEventListener('click', () => void runGrid());
  onModulusChange(() => {
    if (!snapshot && !grid.childElementCount) return;
    keys = null;
    grid.replaceChildren();
    void compute();
  });

  root.replaceChildren(
    panelIntro(
      'Two classes, one key',
      'Exhibit 01 checked each class on its own. But classes can talk to each other. Two classes that put their keys together can multiply and divide them — and every key is a power of the same secret k0.',
      'Akl and Taylor (1983) showed it themselves: their own ad hoc choice of t passes every single-class check and still lets two classes compute a key neither may read. Their Proposition 2 says exactly when a group can: when the gcd of its t divides the target’s t. Pick an assignment, a coalition and a target, and pool the keys.',
    ),
    diagram,
    h('div', { class: 'controls' },
      control('tk-assign', 'Assignment of t', selectWrap(assign), 'All three satisfy “t_holder divides t_target exactly when the target is below the holder”.'),
      h('fieldset', { class: 'control' }, h('legend', {}, 'Coalition (two or more classes)'),
        h('div', { class: 'radio-row' }, ...boxes.map((b, i) => h('label', { class: 'check-control', for: `tk-m-${i}` }, b, SIX.names[i])))),
      control('tk-target', 'Target: the key they want', selectWrap(target)),
      h('div', { class: 'action-row' }, run, ' ', gridRun),
    ),
    out,
    grid,
    note('info', 'Fig. 1 is Akl and Taylor’s ad hoc assignment (t = 1, 2, 3, 4, 6, 9) and its break, K_Payroll^−2 · K_Lab = k0^(−8+9) = k0, both in their 1983 paper (§3.2). Fig. 2 is their prime assignment, eq. (2), which their Proposition 3 shows no coalition can break this way. MacKinnon, Taylor, Meijer and Akl (1985) reprint both figures; Fig. 3 is their canonical assignment, built from chains of prime powers, which keeps condition (b) with smaller numbers.'),
    h('div', { class: 'callout callout-info', id: 'tk-kinds' },
      h('p', {}, h('strong', {}, 'Four different things. Keep them apart.')),
      h('dl', { class: 'readout' },
        h('dt', {}, 'Direction (divisibility)'),
        h('dd', {}, 'Which class derives which key: t_holder divides t_target. It is checked one class at a time. A “may read” graph with a cycle is not a partial order, and the code refuses one before it assigns any t.'),
        h('dt', {}, 'Condition (b) (a gcd test)'),
        h('dd', {}, 'Akl and Taylor’s Proposition 2, written by MacKinnon et al. as condition (b): for every class, the gcd of its outsiders’ t must not divide its own t. The table above is arithmetic about these t values, not a security proof.'),
        h('dt', {}, 'The pair grid (an observation)'),
        h('dd', {}, 'Every pair of classes against every key neither may read, by the gcd route only. Larger coalitions and other attacks are not tried there.'),
        h('dt', {}, 'Security (assumed, not shown)'),
        h('dd', {}, 'Akl and Taylor’s Appendix A rests on one belief: that taking r-th roots modulo M, for any whole r > 1, is as hard as factoring M (Rabin had proved it for r = 2). Under it, no method that works for every k0 turns a coalition’s keys into a key whose t their gcd does not divide. The belief needs M to stay unfactored: p and q random, secret and destroyed. If p or q leaks, it no longer holds. No proof is run on this page.'))),
    threatModel({
      attacker: 'Two or more classes, pooling the keys the authority gave them.',
      access: 'Their keys; every class’s public t; the modulus M.',
      trusted: 'The authority and the hardness of taking roots modulo M.',
      success: 'The key of a class that no member of the coalition may read, equal to the authority’s.',
      notShown: 'That the gcd route is the ONLY attack. Akl and Taylor argue it (Proposition 2 and Appendix A) from the belief that roots modulo M are as hard as factoring; the page runs the gcd route, not that argument.',
    }),
  );
  drawDiagram();
  void compute();
}
