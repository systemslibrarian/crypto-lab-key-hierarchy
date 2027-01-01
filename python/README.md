# Key Hierarchy — Python kit

Pool two classes' keys in an Akl–Taylor hierarchy and derive a key neither may read, in plain Python.

```bash
python run_game.py starters/server.py --exercise ad-hoc
python run_game.py solutions/worked.py --exercise ad-hoc-any --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def recover(oracle) -> dict:`. It calls `oracle.collude()`
once, with no arguments, and returns `{"key": str}`, the target's key as a
decimal string. You win when it is the key of the target class.

As on the page, your program runs in a separate Python process. It receives an
oracle with the method `collude` and nothing else. A second call, an argument,
a malformed answer, an exception or more than 4 seconds ends the whole run.

## Exercises

- `ad-hoc`: t = (1, a, b, a², ab, b²) for two primes below 256; Payroll and Lab against the Director.
- `ad-hoc-any`: the same assignment; any two classes, any class neither may read.
- `akl-taylor`: Akl–Taylor's primes (six primes below 256); the same cases.

## Files

- `labkit/game.py` — the game, implemented independently of the page from the
  same definitions (Miller–Rabin primes, K = k0^t mod M, the same 29 cases).
- `fixtures/cases.json` — the paper's Fig. 1 and Fig. 2 values over the toy
  modulus 3233 and nine games the page dealt, with the views each program saw;
  the tests check the kit's assignment code against them and replay the games.
- `starters/server.py` — one call, then a guess.
- `solutions/worked.py` — extended Euclid on the two t: success 1, 11/29 and 0.
- `solutions/control.py` — a member's own key: never a win.
