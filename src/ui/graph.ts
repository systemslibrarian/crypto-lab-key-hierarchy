/**
 * The hierarchy drawn as a Hasse diagram: higher classes above, a line for each
 * "may read" edge. Each node carries its name and a second line (its t, usually).
 * A mark is always icon + word + colour (never colour alone): YOU, WANT, IN COALITION,
 * CHANGED, NEW. The same facts are in a table beside every diagram.
 */
import type { Poset } from '../hier/poset';

export type Mark = 'you' | 'want' | 'member' | 'changed' | 'new' | 'reached';
const MARK_TEXT: Record<Mark, string> = { you: '★ YOU', want: '◎ WANT', member: '● COALITION', changed: '△ CHANGED', new: '✚ NEW', reached: '✓ REACHED' };

const SVG = 'http://www.w3.org/2000/svg';
const el = (tag: string, attrs: Record<string, string | number>, text?: string): SVGElement => {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  if (text !== undefined) n.textContent = text;
  return n;
};

/** Level of each class: 0 for classes no one is above, else 1 + the deepest parent. */
function levels(P: Poset): number[] {
  const lv = P.names.map(() => 0);
  let changed = true;
  while (changed) {
    changed = false;
    P.children.forEach((cs, i) => cs.forEach((c) => {
      if (lv[c] < lv[i] + 1) {
        lv[c] = lv[i] + 1;
        changed = true;
      }
    }));
  }
  return lv;
}

export function hasse(P: Poset, sub: (i: number) => string, marks: ReadonlyMap<number, Mark> = new Map(), label = 'The class hierarchy'): SVGElement {
  const lv = levels(P);
  const rows = Math.max(...lv) + 1;
  const W = 640;
  const widest = Math.max(...Array.from({ length: rows }, (_, r) => lv.filter((x) => x === r).length));
  const NW = Math.min(150, Math.floor(W / (widest + 1)) - 8);
  const NH = 74;
  const rowH = 124;
  const H = rows * rowH - (rowH - NH) + 20;
  const pos: { x: number; y: number }[] = [];
  for (let r = 0; r < rows; r++) {
    const inRow = P.names.map((_, i) => i).filter((i) => lv[i] === r);
    inRow.forEach((i, k) => {
      pos[i] = { x: (W * (k + 1)) / (inRow.length + 1), y: 10 + r * rowH + NH / 2 };
    });
  }
  const summary = P.names.map((n, i) => `${n} (${sub(i)})${marks.get(i) ? `, ${MARK_TEXT[marks.get(i)!].slice(2).toLowerCase()}` : ''}`).join('; ');
  const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, class: 'hasse', role: 'img', 'aria-label': `${label}: ${summary}. Lines run from a class down to each class it may read.` });
  for (const [i, cs] of P.children.entries()) for (const c of cs) {
    svg.append(el('line', { x1: pos[i].x, y1: pos[i].y + NH / 2, x2: pos[c].x, y2: pos[c].y - NH / 2, class: 'hasse-edge' }));
  }
  P.names.forEach((name, i) => {
    const m = marks.get(i);
    const g = el('g', { class: `hasse-node${m ? ` hasse-${m}` : ''}`, 'data-class': name });
    g.append(el('rect', { x: pos[i].x - NW / 2, y: pos[i].y - NH / 2, width: NW, height: NH, rx: 9 }));
    g.append(el('text', { x: pos[i].x, y: pos[i].y - (m ? 14 : 4), class: 'hasse-name', 'text-anchor': 'middle' }, name));
    g.append(el('text', { x: pos[i].x, y: pos[i].y + (m ? 5 : 15), class: 'hasse-sub', 'text-anchor': 'middle' }, sub(i)));
    if (m) g.append(el('text', { x: pos[i].x, y: pos[i].y + 25, class: 'hasse-mark', 'text-anchor': 'middle' }, MARK_TEXT[m]));
    svg.append(g);
  });
  return svg;
}
