/**
 * Exhibit 04 — Edge tokens. Atallah et al.'s extended scheme (TISSEC 2009 §5) with
 * HMAC-SHA-256 and AES-256-GCM: keys derived along the edges, not by exponents.
 */
import { deriveAbff, edgeKey, edgeName, reachable, setupAbff, toHex, type AbffScheme } from '../hier/abff';
import { bitLength } from '../hier/bigmath';
import { ASSIGNMENTS, LAB, PAYROLL, RESEARCH, SIX } from '../hier/poset';
import { DEFAULT_RANDOM } from '../rng';
import { hasse, type Mark } from './graph';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { list, nameOf } from './fmt';
import { getModulus } from './store';

const short = (b: Uint8Array): string => {
  const s = toHex(b);
  return `${s.slice(0, 12)}…${s.slice(-6)}`;
};

export function renderEdgesPanel(root: HTMLElement): void {
  const fresh = h('button', { type: 'button', class: 'btn btn-ghost', id: 'et-new' }, 'New secrets and labels');
  const from = select('et-from', SIX.names.map((n, i) => [String(i), n]), '0');
  const to = select('et-to', SIX.names.map((n, i) => [String(i), n]), String(LAB));
  const tamper = h('input', { type: 'checkbox', id: 'et-tamper' }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'et-run' }, 'Walk the edges');
  const diagram = h('div', { class: 'hasse-wrap', id: 'et-diagram' });
  const table = h('div', { id: 'et-public-out' });
  const out = h('div', { id: 'et-out', class: 'output', 'aria-live': 'polite' });
  const coalition = h('div', { id: 'et-coalition' });
  const storage = h('div', { id: 'et-storage-out' });
  let s: AbffScheme | null = null;

  function drawDiagram(): void {
    const marks = new Map<number, Mark>([[Number(from.value), 'you']]);
    if (to.value !== from.value) marks.set(Number(to.value), 'want');
    diagram.replaceChildren(hasse(SIX, (i) => (s ? `ℓ = ${toHex(s.pub.labels[i]).slice(0, 8)}…` : ''), marks, 'Atallah et al.’s edge tokens'));
  }

  function publicOf(sc: AbffScheme): AbffScheme['pub'] {
    if (!tamper.checked) return sc.pub;
    const edges = new Map(sc.pub.edges);
    const y = edges.get(edgeName(RESEARCH, LAB))!.slice();
    y[20] ^= 0x01; // one bit of the ciphertext
    edges.set(edgeName(RESEARCH, LAB), y);
    return { ...sc.pub, edges };
  }

  function showPublic(sc: AbffScheme): void {
    const pub = publicOf(sc);
    table.replaceChildren(
      h('h3', {}, 'Everything that is public'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Public labels and edge values', tabindex: '0' },
        h('table', { class: 'kat-table compact', id: 'et-public' },
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Item'), h('th', { scope: 'col' }, 'Public value (hex)'))),
          h('tbody', {},
            ...SIX.names.map((n, i) => h('tr', {}, h('th', { scope: 'row' }, `label ℓ of ${n}`), h('td', {}, h('code', {}, toHex(pub.labels[i]))))),
            ...[...pub.edges].map(([name, y]) => {
              const [i, j] = edgeKey(name);
              return h('tr', { 'data-edge': name }, h('th', { scope: 'row' }, `edge ${nameOf(i)} → ${nameOf(j)}`), h('td', {}, h('code', {}, short(y)), ` (${y.length} bytes)`));
            })))),
    );
  }

  async function walk(): Promise<void> {
    if (!s) return;
    const sc = s;
    drawDiagram();
    const i = Number(from.value);
    const j = Number(to.value);
    const pub = publicOf(sc);
    const d = await deriveAbff(SIX, pub, i, sc.t[i], sc.k[i], j);
    const steps = d.steps.map((st) => h('div', { class: 'eq-line' },
      h('span', { class: 'trace-tag' }, `EDGE ${nameOf(st.from).toUpperCase()} → ${nameOf(st.to).toUpperCase()}`),
      h('p', {}, 'r = HMAC-SHA-256(t_', nameOf(st.from), ', ℓ_', nameOf(st.to), ') = ', h('code', {}, short(st.r))),
      h('p', {}, 'AES-256-GCM-decrypt the public edge value with r → t_', nameOf(st.to), ' = ', h('code', {}, short(st.t)), ', k_', nameOf(st.to), ' = ', h('code', {}, short(st.k)))));
    let v: HTMLElement;
    if (d.ok) {
      const match = toHex(d.key) === toHex(sc.k[j]);
      v = match ? verdict('pass', `DERIVED — ${d.steps.length} edge${d.steps.length === 1 ? '' : 's'} walked; ${nameOf(j)}’s key equals the authority’s.`) : verdict('fail', 'WRONG KEY.');
      v.setAttribute('data-verdict', match ? 'derived' : 'wrong');
    } else if (/authentication/.test(d.reason)) {
      v = verdict('pass', `REJECTED — ${d.reason}. No key is produced from a tampered edge.`);
      v.setAttribute('data-verdict', 'rejected');
    } else {
      v = verdict('pass', `REFUSED, AS IT SHOULD BE — ${d.reason}.`);
      v.setAttribute('data-verdict', 'refused');
    }
    out.replaceChildren(...steps, v, rawData('et-raw', 'This exhibit’s bytes as data', {
      S: sc.S.map(toHex),
      labels: pub.labels.map(toHex),
      t: sc.t.map(toHex),
      k: sc.k.map(toHex),
      edges: Object.fromEntries([...pub.edges].map(([n, y]) => [n, toHex(y)])),
      derivation: { from: i, to: j, ok: d.ok, steps: d.steps.map((st) => ({ from: st.from, to: st.to, r: toHex(st.r), t: toHex(st.t), k: toHex(st.k) })) },
    }));
  }

  async function showCoalition(sc: AbffScheme): Promise<void> {
    const got = await reachable(sc.pub, new Map([[PAYROLL, sc.t[PAYROLL]], [LAB, sc.t[LAB]]]));
    const reached = [...got.keys()].sort((a, b) => a - b);
    const extra = reached.filter((c) => c !== PAYROLL && c !== LAB);
    const v = extra.length === 0
      ? verdict('pass', 'PAYROLL + LAB REACH NOTHING BEYOND THEMSELVES — every t they hold was tried on every public edge.')
      : verdict('alarm', `PAYROLL + LAB REACHED ${list(extra.map(nameOf)).toUpperCase()}.`);
    v.setAttribute('data-verdict', extra.length === 0 ? 'coalition-contained' : 'coalition-escaped');
    coalition.replaceChildren(h('h3', {}, 'Exhibit 02’s coalition, here'), h('p', {}, `Payroll and Lab pool their secrets. Reached: ${list(reached.map(nameOf))}.`), v);
  }

  async function showStorage(sc: AbffScheme): Promise<void> {
    const m = await getModulus();
    const t = ASSIGNMENTS.fig2.t();
    const Mbits = bitLength(m.n);
    const tbits = t.reduce((a, x) => a + bitLength(x), 0);
    const edgeBytes = [...sc.pub.edges.values()].reduce((a, y) => a + y.length, 0);
    const labelBits = sc.pub.labels.length * 128;
    storage.replaceChildren(
      h('h3', {}, 'What each scheme stores and costs, for this hierarchy'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Storage compared', tabindex: '0' },
        h('table', { class: 'kat-table compare-table', id: 'et-storage' },
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, ''), h('th', { scope: 'col' }, 'Akl–Taylor primes (exhibit 01)'), h('th', { scope: 'col' }, 'Edge tokens (here)'))),
          h('tbody', {},
            h('tr', {}, h('th', { scope: 'row' }, 'Public'), h('td', { 'data-field': 'akl-public' }, `M (${Mbits} bits) + six t values (${tbits} bits) = ${Mbits + tbits} bits`), h('td', { 'data-field': 'abff-public' }, `six labels (${labelBits} bits) + ${sc.pub.edges.size} edge values (${edgeBytes * 8} bits) = ${labelBits + edgeBytes * 8} bits`)),
            h('tr', {}, h('th', { scope: 'row' }, 'Secret, per class'), h('td', {}, `one key, ${Mbits} bits`), h('td', {}, 'one secret S, 256 bits')),
            h('tr', {}, h('th', { scope: 'row' }, 'Deriving a descendant’s key'), h('td', {}, `one modular power; the exponent t_target / t_holder is at most ${bitLength(t.reduce((a, x) => (x > a ? x : a), 0n))} bits here, and the t grow with the number of classes`), h('td', {}, 'one HMAC and one AES-GCM decryption per edge on the path (at most 2 here)')),
            h('tr', {}, h('th', { scope: 'row' }, 'Security rests on'), h('td', {}, 'taking roots modulo M being hard (an RSA-type assumption)'), h('td', {}, 'HMAC behaving as a pseudorandom function and AES-GCM as a secure cipher (proved in Atallah et al. §5)'))))),
    );
  }

  async function regenerate(): Promise<void> {
    s = await setupAbff(SIX, DEFAULT_RANDOM);
    drawDiagram();
    showPublic(s);
    await walk();
    await showCoalition(s);
    await showStorage(s);
  }

  fresh.addEventListener('click', () => void regenerate());
  run.addEventListener('click', () => void walk());
  from.addEventListener('change', drawDiagram);
  to.addEventListener('change', drawDiagram);
  tamper.addEventListener('change', () => {
    if (s) showPublic(s);
    void walk();
  });

  root.replaceChildren(
    panelIntro(
      'Edge tokens',
      'Akl–Taylor puts the whole hierarchy into the exponents. Atallah, Blanton, Fazio and Frikken (2009) put it on the edges instead: each class keeps one secret, and for each line in the diagram the authority publishes a small encrypted token. A class opens the tokens on the way down, one edge at a time.',
      'Opening a token takes the value t of the class above it; nothing opens a token from below. The construction is proved secure against any coalition, from standard assumptions about HMAC and the cipher.',
    ),
    diagram,
    h('div', { class: 'controls' },
      h('div', { class: 'input-row' }, control('et-from', 'You are', selectWrap(from)), control('et-to', 'You want the key of', selectWrap(to))),
      h('label', { class: 'check-control', for: 'et-tamper' }, tamper, 'Flip one bit of the public edge value Research → Lab'),
      h('div', { class: 'action-row' }, run, ' ', fresh),
    ),
    out,
    table,
    coalition,
    storage,
    note('info', 'Atallah et al. leave F and Enc abstract: any pseudorandom function, and any semantically secure symmetric cipher. HMAC-SHA-256, AES-256-GCM, the single bytes 0x00 and 0x01 that encode the paper’s 0 and 1 prefixes, the nonce and the associated data are this lab’s concrete choices, not the paper’s text. Encodings: t_i = HMAC-SHA-256(S_i, 0x00 ‖ ℓ_i), k_i = HMAC-SHA-256(S_i, 0x01 ‖ ℓ_i), and for an edge i → j, r = HMAC-SHA-256(t_i, ℓ_j) and the public value is a 12-byte nonce ‖ AES-256-GCM_r(nonce, t_j ‖ k_j) with ℓ_i ‖ ℓ_j as associated data. S, t and k are 32 bytes, labels 16. Atallah et al.’s shortcut edges, which make long paths short, are not built.'),
    threatModel({
      attacker: 'Any group of classes, pooling their secrets.',
      access: 'Their secrets S; every label and every edge value.',
      trusted: 'The authority; HMAC-SHA-256 as a pseudorandom function; AES-256-GCM.',
      success: 'The key k of a class none of them may read, or a key from a tampered edge.',
      notShown: 'A proof — the page tries every t a coalition holds on every edge, which is evidence, not the theorem in Atallah et al. §5.',
    }),
  );
  drawDiagram();
  void regenerate();
}
