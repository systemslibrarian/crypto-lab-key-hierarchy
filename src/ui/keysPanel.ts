/**
 * Exhibit 01 — Keys down, never up. Akl–Taylor over a real RSA modulus generated
 * in the page, with Akl–Taylor's prime assignment (MacKinnon et al. Fig. 2).
 */
import { classChecks, derive, freshAklKeys, type AklKeys } from '../hier/akl';
import { bitLength } from '../hier/bigmath';
import { ASSIGNMENTS, descendants, SIX } from '../hier/poset';
import { DEFAULT_RANDOM } from '../rng';
import { hasse, type Mark } from './graph';
import { control, evidenceRetired, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { bigCode, hx, nameOf } from './fmt';
import { getModulus, modulusBits, newModulus, onModulusChange } from './store';

const classOptions = (): [string, string][] => SIX.names.map((n, i) => [String(i), n]);

export function renderKeysPanel(root: HTMLElement): void {
  const bits = select('kd-bits', [['1024', '1024 bits'], ['2048', '2048 bits']], String(modulusBits()));
  const fresh = h('button', { type: 'button', class: 'btn btn-ghost', id: 'kd-new' }, 'New modulus and k0');
  const from = select('kd-from', classOptions(), '1');
  const to = select('kd-to', classOptions(), '4');
  const status = h('p', { class: 'help', id: 'kd-status', role: 'status', 'aria-live': 'polite' });
  const diagram = h('div', { class: 'hasse-wrap', id: 'kd-diagram' });
  const out = h('div', { id: 'kd-out', class: 'output' });
  const matrix = h('div', { id: 'kd-matrix-out' });
  const raw = h('div', { id: 'kd-raw-out' });
  let keys: AklKeys | null = null;
  let shown = '';
  let busy = false;

  const t = ASSIGNMENTS.fig2.t();

  function drawDiagram(): void {
    const marks = new Map<number, Mark>([[Number(from.value), 'you']]);
    if (to.value !== from.value) marks.set(Number(to.value), 'want');
    diagram.replaceChildren(hasse(SIX, (i) => `t = ${t[i]}`, marks, 'Akl–Taylor’s prime assignment'));
  }

  function showDerivation(): void {
    if (!keys) return;
    drawDiagram();
    const i = Number(from.value);
    const j = Number(to.value);
    const entitled = descendants(SIX, i).has(j);
    const r = derive(keys.M, keys.t, i, keys.K[i], j);
    const matches = r.ok && r.key === keys.K[j];
    const rows: HTMLElement[] = [
      h('div', { class: 'eq-line' },
        h('span', { class: 'trace-tag' }, 'THE RULE'),
        h('p', { class: 'eq-derivation' }, `t_you = ${keys.t[i]}, t_want = ${keys.t[j]}: ${r.ok ? `${keys.t[j]} / ${keys.t[i]} = ${r.exponent}, a whole number` : `${keys.t[j]} / ${keys.t[i]} is not a whole number`}`)),
    ];
    if (r.ok) {
      rows.push(h('div', { class: 'eq-line' },
        h('span', { class: 'trace-tag' }, 'COMPUTED'),
        h('p', {}, `${nameOf(i)} raises its own key to the power ${r.exponent}, modulo M:`),
        h('p', { class: 'eq-derivation' }, 'K_you^', String(r.exponent), ' mod M = ', bigCode(r.key, 'kd-derived')),
        h('p', {}, `The authority’s key for ${nameOf(j)}: `, bigCode(keys.K[j], 'kd-authority'))));
    }
    const v = r.ok
      ? matches
        ? verdict('pass', `DERIVED — ${nameOf(i)} computed ${nameOf(j)}’s key, byte for byte the authority’s.`)
        : verdict('fail', `WRONG KEY — the derivation did not give ${nameOf(j)}’s key.`)
      : entitled
        ? verdict('fail', `REFUSED — but ${nameOf(i)} should reach ${nameOf(j)}.`)
        : verdict('pass', `REFUSED, AS IT SHOULD BE — ${nameOf(j)} is not below ${nameOf(i)}; reaching it would mean a root modulo M.`);
    v.setAttribute('data-verdict', r.ok ? (matches ? 'derived' : 'wrong') : entitled ? 'wrongly-refused' : 'refused');
    out.replaceChildren(...rows, v);
    shown = `${from.value}>${to.value}`;
    raw.replaceChildren(rawData('kd-raw', 'This exhibit’s numbers as data', {
      bits: bitLength(keys.M),
      M: hx(keys.M),
      k0: hx(keys.k0),
      t: keys.t.map(String),
      K: keys.K.map(hx),
      derivation: { from: i, to: j, exponent: r.ok ? String(r.exponent) : null, key: r.ok ? hx(r.key) : null },
    }));
  }

  function showMatrix(): void {
    if (!keys) return;
    const checks = classChecks(SIX, keys);
    const exact = checks.every((c) => c.ok);
    const head = h('tr', {}, h('th', { scope: 'col' }, 'Holder ↓  target →'), ...SIX.names.map((n) => h('th', { scope: 'col' }, n)));
    const body = SIX.names.map((n, i) => h('tr', {},
      h('th', { scope: 'row' }, n),
      ...SIX.names.map((_, j) => {
        const c = checks.find((x) => x.from === i && x.to === j)!;
        return h('td', { class: c.ok ? 'cell-ok' : 'cell-bad', 'data-derived': String(c.derived), 'data-entitled': String(c.entitled) },
          c.derived ? '✓ derives' : '— refused', c.ok ? '' : ' ✕');
      })));
    const v = exact
      ? verdict('pass', `EVERY CLASS DERIVES EXACTLY ITS DESCENDANTS — ${checks.filter((c) => c.ok).length} of ${checks.length} attempts as the hierarchy says.`)
      : verdict('fail', `${checks.filter((c) => !c.ok).length} attempts disagree with the hierarchy.`);
    v.setAttribute('data-verdict', exact ? 'matrix-exact' : 'matrix-wrong');
    matrix.replaceChildren(
      h('h3', {}, 'Every class against every class'),
      h('p', {}, 'Each cell is a real attempt: the holder raises its key to t_target / t_holder when that is a whole number, and the result is compared with the authority’s key.'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Every derivation attempted', tabindex: '0' },
        h('table', { class: 'kat-table matrix', id: 'kd-matrix' }, h('caption', { class: 'sr-caption' }, 'Who derives whose key'), h('thead', {}, head), h('tbody', {}, ...body))),
      v,
    );
  }

  async function regenerate(draw: boolean): Promise<void> {
    busy = true;
    fresh.setAttribute('disabled', '');
    const b = Number(bits.value);
    status.textContent = `Generating a ${b}-bit RSA modulus in your browser…`;
    out.replaceChildren();
    const m = draw ? await newModulus(b) : await getModulus();
    keys = freshAklKeys(m.n, t, DEFAULT_RANDOM);
    status.textContent = `A fresh ${bitLength(m.n)}-bit modulus M = p·q and a fresh secret k0. p and q are thrown away; only M is public.`;
    fresh.removeAttribute('disabled');
    busy = false;
    showDerivation();
    showMatrix();
  }

  const onPick = (): void => {
    if (`${from.value}>${to.value}` === shown) return; // no-op guard: the same pair keeps its verdict
    showDerivation();
  };
  from.addEventListener('change', onPick);
  to.addEventListener('change', onPick);
  bits.addEventListener('change', () => {
    out.replaceChildren(evidenceRetired(`The modulus size changed to ${bits.value} bits. The derivation shown was for the old modulus; press “New modulus and k0” to compute again.`));
    matrix.replaceChildren();
    shown = '';
  });
  fresh.addEventListener('click', () => void regenerate(true));
  onModulusChange(() => {
    if (!keys || busy) return;
    void getModulus().then((m) => {
      if (keys && keys.M !== m.n) void regenerate(false);
    });
  });

  root.replaceChildren(
    panelIntro(
      'Keys down, never up',
      'An organisation sorts its data into classes: the Director may read everything, Finance reads Payroll and Audit, Research reads Audit and the Lab. Each class encrypts its data under its own key. The question is how to hand out keys so that a higher class can work out every lower class’s key — and a lower class can never work out a higher one.',
      'Akl and Taylor’s 1983 answer, as MacKinnon et al. (1985) restate it (the 1983 paper itself was not read for this lab): one secret number k0, one public number t for each class, and each class’s key is k0 raised to its t, modulo an RSA modulus M. A class can raise its own key to a further power, but it cannot take a root modulo M.',
    ),
    diagram,
    h('div', { class: 'controls' },
      h('div', { class: 'input-row' }, control('kd-from', 'You are', selectWrap(from)), control('kd-to', 'You want the key of', selectWrap(to))),
      h('div', { class: 'input-row' }, control('kd-bits', 'Modulus size', selectWrap(bits)), h('div', { class: 'action-row' }, fresh)),
      status,
    ),
    out,
    matrix,
    note('info', 'The t values are Akl–Taylor’s prime assignment, MacKinnon et al.’s Fig. 2: each class has a prime (Director 2, Finance 3, Research 5, Payroll 7, Audit 11, Lab 13), and a class’s t multiplies the primes of every class ', h('em', {}, 'not'), ' below it. So t_holder divides t_target exactly when the target is below the holder.'),
    raw,
    threatModel({
      attacker: 'One class, holding only its own key and the public M and t values.',
      access: 'Its key K = k0^t mod M; every class’s t; M.',
      trusted: 'The authority, which picked p, q and k0 and threw p and q away; the hardness of taking roots modulo M.',
      success: 'Computing the key of a class that is not below it.',
      notShown: 'That no GROUP of classes can do it — that is exhibit 02. And that roots modulo M are hard: that is an assumption, not something a browser can show.',
    }),
  );
  drawDiagram();
  void regenerate(false);
}
