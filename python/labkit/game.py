"""Native mirror of the Key Hierarchy Challenge: a coalition of two classes derives a key.

For this classroom game only. This is an independent Python implementation of
the page's game (src/challenge/hier-game.ts), written from the same definitions:

Akl-Taylor (ACM TOCS 1983, as MacKinnon, Taylor, Meijer and Akl restate it, IEEE TC
1985): an RSA modulus M, a secret k0, a public integer t_i per class, and the key
K_i = k0^t_i mod M. A class derives a lower class's key as K^(t_lower / t_own).

The poset is MacKinnon et al.'s six-class example: Director above Finance and
Research; Finance above Payroll and Audit; Research above Audit and Lab.

ad hoc assignment: t = (1, a, b, a^2, ab, b^2) for two distinct primes a, b below 256
(MacKinnon et al.'s Fig. 1 is a = 2, b = 3).
Akl-Taylor primes: six distinct primes below 256, t_i = product of the primes of the
classes NOT below i.

python/fixtures/cases.json pins the page's toy values and replays games the page
played through the programs here.
"""

import copy
import secrets

NAMES = ["Director", "Finance", "Research", "Payroll", "Audit", "Lab"]
CHILDREN = {0: [1, 2], 1: [3, 4], 2: [4, 5], 3: [], 4: [], 5: []}
MODULUS_BITS = 1024
SMALL_PRIMES = [n for n in range(2, 256) if all(n % d for d in range(2, n))]

EXERCISES = {
    "ad-hoc": {"assignment": "ad-hoc", "pick": "leaves"},
    "ad-hoc-any": {"assignment": "ad-hoc", "pick": "any"},
    "akl-taylor": {"assignment": "primes", "pick": "any"},
}

# The same refusal texts as the page (src/challenge/hier-game.ts).
COLLUDE_MESSAGE = "collude takes no arguments: call oracle.collude()."
ONCE_MESSAGE = "Your coalition already pooled its keys in this game: oracle.collude() runs once."
RETURN_MESSAGE = 'Return {"key": "<the key as a decimal string below M>"}.'
FIRST_MESSAGE = "Pool your keys first: call oracle.collude()."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def descendants(i):
    """The classes i may read, i included."""
    out, stack = {i}, [i]
    while stack:
        for c in CHILDREN[stack.pop()]:
            if c not in out:
                out.add(c)
                stack.append(c)
    return out


def ad_hoc(a, b):
    return [1, a, b, a * a, a * b, b * b]


def prime_assignment(primes):
    """t_i = product of p_j over the classes j NOT below i."""
    out = []
    for i in range(len(NAMES)):
        below = descendants(i)
        t = 1
        for j, p in enumerate(primes):
            if j not in below:
                t *= p
        out.append(t)
    return out


def cases():
    """The (a, b, target) triples in which neither a nor b may read the target, in the page's order."""
    out = []
    for a in range(6):
        for b in range(a + 1, 6):
            for z in range(6):
                if z not in descendants(a) and z not in descendants(b):
                    out.append((a, b, z))
    return out


def is_probable_prime(n, rng, rounds=40):
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits, rng):
    top = (1 << (bits - 1)) | (1 << (bits - 2))
    while True:
        c = rng.getrandbits(bits) | top | 1
        if is_probable_prime(c, rng):
            return c


def rsa_modulus(bits, rng):
    p = random_prime(bits // 2, rng)
    q = random_prime(bits // 2, rng)
    while q == p:
        q = random_prime(bits // 2, rng)
    return p * q


def deal(exercise, rng=None):
    """One fresh game: (view, key)."""
    from math import gcd

    rng = rng or secrets.SystemRandom()
    ex = EXERCISES[exercise]
    M = rsa_modulus(MODULUS_BITS, rng)
    while True:
        k0 = rng.randrange(2, M - 1)
        if gcd(k0, M) == 1:
            break
    if ex["assignment"] == "ad-hoc":
        t = ad_hoc(*rng.sample(SMALL_PRIMES, 2))
    else:
        t = prime_assignment(rng.sample(SMALL_PRIMES, 6))
    a, b, z = (3, 5, 0) if ex["pick"] == "leaves" else rng.choice(cases())
    K = [pow(k0, ti, M) for ti in t]
    view = {
        "M": str(M),
        "classes": list(NAMES),
        "below": {NAMES[i]: [NAMES[j] for j in sorted(descendants(i))] for i in range(6)},
        "t": {NAMES[i]: t[i] for i in range(6)},
        "coalition": {NAMES[a]: str(K[a]), NAMES[b]: str(K[b])},
        "target": NAMES[z],
    }
    return view, K[z]


class HierGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle
    with the method collude and nothing else, as the page does.
    """

    def __init__(self, exercise="ad-hoc", rng=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        self._exercise = exercise
        self._view, self._key = deal(exercise, rng)
        self._pooled = 0
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def collude(self, argument=None):
        """collude() -> dict: the public values and the coalition's two keys."""
        self._check_open()
        try:
            if not (argument is None or argument == []):
                raise GameError(COLLUDE_MESSAGE)
            if self._pooled >= 1:
                raise GameError(ONCE_MESSAGE)
            self._pooled += 1
        except GameError as error:
            return self._fail(error)
        return copy.deepcopy(self._view)

    def finish(self, answer):
        """Score once: True when the answer is the target's key."""
        self._check_open()
        if not self._pooled:
            self._fail(GameError(FIRST_MESSAGE))
        key = answer.get("key") if type(answer) is dict and set(answer) == {"key"} else None
        ok = type(key) is str and 0 < len(key) <= 700 and key.isdigit() and key.isascii() and (key == "0" or key[0] != "0") and int(key) < int(self._view["M"])
        if not ok:
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        return int(key) == self._key
