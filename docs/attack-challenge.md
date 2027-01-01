# Key Hierarchy — Challenge worksheet

You are a coalition of two classes in an Akl–Taylor key hierarchy. Pool your keys
and derive the key of a class **neither of you may read**. This worksheet goes
with the Challenge tab of the lab (and the Python kit you can download from it).

## The game

- The hierarchy is Akl and Taylor's six-class example: the Director above
  Finance and Research; Finance above Payroll and Audit; Research above Audit
  and Lab.
- Each game draws a fresh 1024-bit RSA modulus M (two random 512-bit primes), a
  fresh secret k0 and fresh primes for the assignment, and gives every class the
  key K = k0^t mod M.
- Your program defines `def recover(oracle) -> dict:` and returns
  `{"key": str}`, the target's key as a decimal string below M.
- It calls `oracle.collude()` **once**, with no arguments. The view is
  `{"M", "classes", "below", "t", "coalition", "target"}`: M and the keys as
  decimal strings, every class's t as an integer, the classes each class may
  read, your two classes and their keys, and the target class.
- A second call, an argument, a malformed answer, an exception or more than 4
  seconds ends the whole batch, and no success rate is reported.

## Exercises

| Exercise | Assignment | Coalition and target | Your prediction | Measured (N, 95% interval) |
|---|---|---|---|---|
| `ad-hoc` | t = (1, a, b, a², ab, b²), a ≠ b primes below 256 | Payroll + Lab → Director | | |
| `ad-hoc-any` | the same | any two classes, any class neither may read | | |
| `akl-taylor` | six distinct primes below 256, t_i = product of the primes of the classes not below i | the same | | |

## Expected outcomes (derived before the code was written)

- Two keys K_a = k0^{t_a} and K_b = k0^{t_b} give every k0^{x·t_a + y·t_b}.
  Extended Euclid finds x, y with x·t_a + y·t_b = g = gcd(t_a, t_b), so the
  coalition holds k0^g, and then any key whose t is a multiple of g.
- `ad-hoc`: gcd(a², b²) = 1, so the coalition computes k0 itself, the Director's
  key (Akl and Taylor's own Fig. 1 example is a = 2, b = 3: K_Payroll^−2·K_Lab =
  k0). Success 1.
- `ad-hoc-any`: of the 29 ways to pick two classes and a class neither may read,
  the gcd divides the target's t in 11 — for every choice of a and b (checked for
  2, 3; 5, 7; 11, 2; 251, 241). Success 11/29, about 0.38.
- `akl-taylor`: the target's own prime divides every outsider's t and not the
  target's, so the gcd never divides. Success 0 for the gcd route; nothing better
  is known short of taking a root modulo M.
- **Worked program** (the gcd route) reaches 1, 11/29 and 0. **Control** (a
  member's own key) reaches 0.

The unit suite plays both programs against games the page dealt; the Python
suite replays the same games through its own implementation.

## Negative controls and interpretation

- A broken rule ends the run and is never counted as a loss.
- The control's answer is a real key the coalition holds — of the wrong class.
  Winning means computing a key no member was given.
- `ad-hoc-any` is a measurement: compare the interval with 11/29, and expect
  about one run in twenty to miss it.
- These results concern this toy hierarchy and 1024-bit moduli. They say
  nothing about any deployed system.

## Questions

1. Why does Payroll + Lab reach the Director under the ad hoc assignment but
   stop at k0^g under the primes?
2. Which single-class check would have caught the ad hoc assignment's weakness?
   (Exhibit 02 shows every one of them passing.)
3. State Akl and Taylor's gcd condition (their Proposition 2; MacKinnon et al.'s
   condition (b)) in your own words.

## Further reading

- **The scheme, its collusion break and the prime assignment.** Akl and Taylor, “Cryptographic solution to a problem of access control in a hierarchy,” ACM TOCS 1(3), 1983. [doi:10.1145/357369.357372](https://doi.org/10.1145/357369.357372)
- **The time-bound scheme.** Yeh, “An RSA-based time-bound hierarchical key assignment scheme for electronic article subscription,” ACM CIKM 2005. [doi:10.1145/1099554.1099629](https://doi.org/10.1145/1099554.1099629)
- **The time-bound scheme with sets of periods.** Yeh, “A secure time-bound hierarchical key assignment scheme based on RSA public key cryptosystem,” IPL 105(4), 2008. [doi:10.1016/j.ipl.2007.08.017](https://doi.org/10.1016/j.ipl.2007.08.017)
- **A time-bound scheme broken.** Ateniese, De Santis, Ferrara and Masucci, “Provably-secure time-bound hierarchical key assignment schemes,” ACM CCS 2006. [doi:10.1145/1180405.1180441](https://doi.org/10.1145/1180405.1180441)
- **Edge tokens.** Atallah, Blanton, Fazio and Frikken, “Dynamic and Efficient Key Management for Access Hierarchies,” ACM TISSEC 12(3), 2009. [doi:10.1145/1455526.1455531](https://doi.org/10.1145/1455526.1455531)
- **HMAC.** Krawczyk, Bellare and Canetti, RFC 2104, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104)
- **GCM.** Dworkin, NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D)
- **Condition (b) and the canonical assignment.** MacKinnon, Taylor, Meijer and Akl, “An Optimal Algorithm for Assigning Cryptographic Keys to Control Access in a Hierarchy,” IEEE TC C-34(9), 1985. [doi:10.1109/tc.1985.1676635](https://doi.org/10.1109/tc.1985.1676635)
