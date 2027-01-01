import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createHierGame, EXERCISES, type ExerciseId, type HierAnswer } from './challenge/hier-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `def egcd(a, b):
    # Returns g, x, y with a * x + b * y == g == gcd(a, b).
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y


def recover(oracle) -> dict:
    v = oracle.collude()
    M = int(v["M"])
    (a, ka), (b, kb) = list(v["coalition"].items())
    g, x, y = egcd(v["t"][a], v["t"][b])
    # K_a^x * K_b^y = k0^(x*t_a + y*t_b) = k0^g. A negative power is an inverse mod M.
    kg = pow(int(ka), x, M) * pow(int(kb), y, M) % M
    tt = v["t"][v["target"]]
    if tt % g:
        # Only k0^g: going on would mean taking a root modulo M.
        return {"key": "0"}
    return {"key": str(pow(kg, tt // g, M))}
`;

export const PYTHON_CONTROL = `def recover(oracle) -> dict:
    # Control: a coalition member's own key. A real key, of the wrong class.
    v = oracle.collude()
    return {"key": list(v["coalition"].values())[0]}
`;

export const PYTHON_STARTER = `def recover(oracle) -> dict:
    # One call per game: your coalition pools its keys.
    v = oracle.collude()
    # v["M"]: the RSA modulus, as a decimal string (int(v["M"]) to compute with it).
    # v["t"][name]: each class's public integer t.
    # v["below"][name]: the classes each class may read (itself included).
    # v["coalition"]: your two classes and their keys K = k0^t mod M, as decimal strings.
    # v["target"]: the class whose key you must derive. Neither of you may read it.
    # Return the key as a decimal string. TODO: derive it. This guesses.
    return {"key": "1"}
`;

const starter = `async function recover(oracle) {
  const v = await oracle.collude();
  return { key: '1' };
}`;
const JS_CONTROL = `async function recover(oracle) {
  const v = await oracle.collude();
  return { key: Object.values(v.coalition)[0] };
}`;

const apiHint = 'async function recover(oracle) returns { key }, the target class’s key as a decimal string. await oracle.collude() returns the public values and the coalition’s two keys.';
const pythonApiHint = 'def recover(oracle) -> dict: return {"key": str}. Call oracle.collude() once, with no arguments. It returns {"M", "classes", "below", "t", "coalition", "target"}: M and the keys are decimal strings, every t an integer.';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def recover(oracle) -&gt; dict</code>. It returns <code>{"key": ...}</code>: the target class’s key, as a decimal string.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.collude()</code>. A program that starts with <code>async def</code> must write <code>await oracle.collude()</code>.'],
  ['Return shapes', 'The view is a dict. Big numbers arrive as decimal strings: <code>int(v["M"])</code>. <code>pow(x, e, M)</code> with a negative <code>e</code> is an inverse mod M.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in whole numbers modulo an RSA modulus, not bytes. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'key-hierarchy';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'key-hierarchy';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string }>> = {
  'ad-hoc': { best: 'Success 100%', why: 'Payroll has t = a² and Lab t = b² for two different primes, so gcd = 1: extended Euclid gives x·a² + y·b² = 1, and K_Payroll^x·K_Lab^y = k0 — the Director’s key itself. Every game is won.' },
  'ad-hoc-any': { best: 'Success 11 in 29, about 38%', why: 'Of the 29 ways to pick two classes and a key neither may read, the gcd of the pair’s t divides the target’s t in 11, whatever the two primes are. In the other 18 the coalition holds only k0^g, and going on would mean a root modulo M.' },
  'akl-taylor': { best: 'Success 0%', why: 'Under Akl–Taylor’s primes the target’s own prime divides every outsider’s t but not the target’s, so in all 29 cases the gcd never divides. The coalition holds k0^g and nothing that leads to the key without a root modulo M.' },
};

function exercise(id: ExerciseId): StudentExercise<HierAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description:
      ex.pick === 'leaves'
        ? 'A six-class hierarchy keyed with an ad hoc Akl–Taylor assignment over a fresh 1024-bit modulus. Your coalition is Payroll and Lab. Derive the Director’s key.'
        : `A six-class hierarchy keyed with ${ex.assignment === 'ad-hoc' ? 'an ad hoc assignment' : 'Akl–Taylor’s prime assignment'} over a fresh 1024-bit modulus. Your coalition is two classes; derive the key of a class neither may read.`,
    inputHint: 'oracle.collude() returns the modulus, every class’s t, what each class may read, your two keys and the target.',
    apiHint,
    metric: {
      kind: 'recovery',
      explanation: 'Success rate = games in which your answer is the target class’s key ÷ games. Each game is a fresh modulus, k0 and assignment. The 95% interval is the Wilson interval.',
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: 'Each game draws a fresh RSA modulus (two 512-bit primes), a fresh k0 and fresh primes for the assignment, and computes every key as k0^t mod M. You are handed two of those keys and all the public values.',
      budget: 'One call of oracle.collude() in each game.',
      predict: 'Before you run: in which exercise can your coalition always derive the key, in which never, and in which sometimes — and how often?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: starter,
      pythonSource: PYTHON_WORKED,
      title: 'Combine the two keys by extended Euclid',
      prediction: e.best,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: a member’s own key',
        prediction: 'Success 0%.',
        explanation: 'The control answers with a key the coalition really holds — but of the wrong class. A coalition wins only by computing a key none of its members was given.',
      },
    },
    createGame: () => createHierGame(id),
  };
}

export const hierExercises: readonly StudentExercise<HierAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountHierChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: hierExercises,
    kind: 'Recover',
    level: 'Intermediate',
    goal: 'Pool two classes’ keys and write a Python program that derives the key of a class neither may read — first against an ad hoc assignment, then against Akl–Taylor’s primes.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'In Akl–Taylor’s scheme every key is a power of one secret, k0. Two classes that pool their keys can multiply and divide powers of k0. You are that coalition: you see the public values and your two keys, and you name the key of a class above or beside you.',
    rules: 'Your program calls oracle.collude() once, with no arguments, and returns {"key": str}, a decimal string. You win when it is the target class’s key. A second call, an argument, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, on a fresh modulus. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, your coalition and its target.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict the success rate of the worked program in each exercise.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'Explain why Payroll and Lab reach the Director under the ad hoc assignment and stop at k0 to a power under the primes.',
        'Exhibit 02 runs every pair against every target. Say which condition Akl and Taylor’s Proposition 2 gives (MacKinnon et al.’s condition (b)), and why checking each class alone cannot find the problem.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates with their intervals, and one paragraph on what a coalition can compute from powers of one secret.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-key-hierarchy/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'key-hierarchy-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'key-hierarchy-coalition-experiment.json',
    onMount: adaptQuickReference,
  });
}
