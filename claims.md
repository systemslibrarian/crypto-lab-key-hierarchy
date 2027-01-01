# Claims and their evidence — Key Hierarchy

Every claim the page makes, how it is produced, and the test that holds it. "Unit" tests are in
`src/**/*.test.ts` (Vitest); "claims" tests in `e2e/claims.spec.ts` and
`e2e/student-challenge.claims.spec.ts` (Playwright, against the production build).

| Claim | Execution mode | Evidence | Source | Interpretation limit |
|---|---|---|---|---|
| The RSA modulus has exactly the requested size and two distinct prime factors; Miller–Rabin accepts known primes and rejects Carmichael numbers and Mersenne composites | computed | unit `Miller–Rabin: known primes…`, `an RSA modulus has exactly the requested size…` | — | 40 random bases: a probabilistic test |
| Akl–Taylor keys K = k0^t mod M; a higher class derives a lower key as K^{t_to/t_from}; upward is refused | computed | unit `hand-checkable KAT…`, `mid-size KAT…`, `a higher class derives a lower key…`; claims `keys down, never up: every key and derivation recomputed with BigInt outside the page…` | Akl–Taylor 1983 §3.2, eq. (1) | That roots modulo M are hard is assumed (their Appendix A), not shown |
| Fig. 2 (primes) and Fig. 3 (canonical) t values | computed | unit `Fig. 2: Akl–Taylor’s primes…`, `Fig. 3: the canonical assignment…`; claims grid test | Akl–Taylor eq. (2), Fig. 2 (reprinted as MacKinnon et al. Fig. 2); MacKinnon et al. Fig. 3 | — |
| Every class derives exactly its descendants (36 of 36), for all three assignments | computed | unit `condition (a) holds for all three assignments…`; claims `keys down…` (every matrix cell) | Akl–Taylor §3.2 (t_j \| t_i iff U_i ≤ U_j); MacKinnon et al. condition (a) | A single-class property |
| Condition (b) fails on Fig. 1 for Director, Finance, Research, Audit; holds on Figs. 2, 3 | computed | unit `condition (b): fails on Fig. 1…` | Akl–Taylor Proposition 2; MacKinnon et al. condition (b) | — |
| A coalition computes k0^g by extended Euclid and derives any key whose t is a multiple of g; Payroll + Lab compute k0 under Fig. 1 | computed | unit `the paper’s own example…`; claims `the negative claim…` | Akl–Taylor §3.2, Fig. 1 and Proposition 2 (p. 243) | — |
| The pair grid: 11 of 29 forbidden keys derived under Fig. 1, none under Figs. 2 and 3 | computed | unit `the pair grid…`, `every ad hoc assignment…`; claims `two classes, one key: the grid re-derived…` | Akl–Taylor Propositions 2 and 3; brief C | The gcd route only; no other attack is tried |
| A coalition with a member who may read the target, or of one class, is refused | computed | unit `FAIL-CLOSED: fewer than two classes…`; claims `FAIL-CLOSED: a one-class coalition…` | — | — |
| Yeh's scheme: each subscriber derives exactly the (class, week) keys bought | computed | unit `each subscriber derives exactly…`, `Yeh 2005 §2: class keys…`, `Yeh 2005 §2 example: a user in C2 for periods 2–4…`; claims `keys that expire…` | Yeh 2005 §2; Ateniese et al. Fig. 3 | The page's three-class hierarchy; Yeh's six-class example in the unit suite |
| Ateniese et al.'s collusion gives k(Sports, week 3), equal to the authority's | computed | unit `the collusion: β = 345545…`, `over a fresh 512-bit modulus…`; claims `keys that expire: Ateniese et al.’s attack re-derived from the published p and q` | Ateniese et al. §4.2, Lemma 4.10 | The basic case only (gcd(e_u, g_t3) = 1) |
| Yeh's 2008 journal version uses sets of weeks; the same attack applies | computed (unit) | unit `Yeh 2008 (sets of periods): the lab’s collude() on A in Sports for {1, 3}…`, `Yeh 2008 §3: his set-based example pair…`; claims `review H2 and H3: …` (the sentence) | Yeh 2008 §2 | The basic case, as above |
| HMAC-SHA-256 and AES-256-GCM match RFC 4231 TC 6–7 and GCM Test Case 16; a flipped tag bit is rejected | computed | unit `RFC 4231 test cases 6 and 7…`, `GCM specification Test Case 16…` | RFC 4231; GCM specification | WebCrypto's implementations |
| Edge tokens: every class derives exactly its descendants by walking edges; a tampered edge stops the walk; Payroll + Lab reach nothing more | computed | unit `fixture: t_Director…`, `every class derives exactly…`, `FAIL-CLOSED: a tampered edge…`, `the exhibit-02 coalition…`; claims `edge tokens: every HMAC and AES-GCM step re-derived with node:crypto…` | Atallah et al. §5 | A search over the coalition's t values, not the paper's proof |
| Adding Archive changes the t of Finance, Payroll, Audit, Lab (Akl–Taylor) and no existing key (edge tokens) | computed | unit `Akl–Taylor: adding Archive…`, `Atallah et al.: adding a class…`; claims `adding and revoking…` | Atallah et al. §6 | This hierarchy |
| Revoking Finance → Audit: with the same k0 Finance still derives Audit (exponent 21); edge tokens relabel Audit and Finance no longer reaches it | computed | unit `Akl–Taylor: revoking…`, `Atallah et al.: revoking…`; claims `adding and revoking…` | Atallah et al. §6 | Old data under old keys stays readable in either scheme |
| Revoking Finance → Audit: only Finance loses Audit's key; the Director keeps it by Director → Research → Audit (both schemes, each class tried with its own key); deleting Director → Finance takes Finance and Payroll from the Director but not Audit | computed | unit `review H1: deleting Finance → Audit removes only Finance’s route…`, `review H1: deleting Director → Finance…`; claims `review H1: key epochs and routes…` | Atallah et al. §6 | This hierarchy; class-level edges, not users |
| Key epochs: the epoch-0 AES-256-GCM record of Audit opens with the key Finance kept; the epoch-1 record does not; with Akl–Taylor and the same k0 Audit's key never changes | computed | unit `review H1: old versus new ciphertext…`; claims `review H1: key epochs and routes…` (both records re-opened with node:crypto) | Atallah et al. §6 (the ex-member problem) | A revocation erases nothing; re-encryption and user revocation are not built |
| A "may read" graph with a cycle, a self-loop, a dangling or repeated edge or a duplicate name is refused before any t is assigned | computed | unit `review H2: cycles, self-loops…`, `review H2: the lab’s own hierarchies are accepted…` | Atallah et al. Thm 5.3 is stated for DAGs | The page's hierarchy is fixed; there is no graph editor |
| Direction, condition (b), the pair grid and security are four different things; security rests on Akl–Taylor's belief that r-th roots modulo M are as hard as factoring; the attribution of Akl–Taylor, MacKinnon et al. and Yeh, and the lab's own encodings, are stated on the page | displayed | claims `review H2 and H3: …` | Akl–Taylor §3.2, Appendix A; MacKinnon et al.; Yeh 2005, 2008; Ateniese et al.; Atallah et al. §5 | — |
| Challenge: the worked program wins 1, 11/29 and 0; the control never | computed | unit `the worked program wins exactly as predicted…`; claims `the worked Python program wins exactly as predicted — 1 and 0…`; Python kit | brief H | ad-hoc-any is a measurement with an interval |
| Every random value comes from crypto.getRandomValues | computed | unit `the shipped default source is crypto.getRandomValues`, `each game draws from crypto.getRandomValues by default…` | — | — |
| Negative claim | computed | claims `the negative claim: every class check passes and Payroll + Lab compute the Director’s key` | Akl–Taylor §3.2, Fig. 1 (p. 243) | See below |

## Negative claim (§4.1d)

> Passing every single-class check — each class derives exactly the classes below it — does not make an Akl–Taylor assignment collusion-resistant. On Akl and Taylor's own Fig. 1 assignment, Payroll and Lab together compute the Director's key, and with it every key in the hierarchy.

Fixture: exhibit 02, assignment "Ad hoc (Akl–Taylor, Fig. 1)", coalition Payroll + Lab, target Director. All six
single-class checks are enforced and green (36 of 36 derivations as the hierarchy says); extended
Euclid gives (−2)·4 + 1·9 = 1; K_Payroll^−2 · K_Lab equals the Director's key, k0 — **EVERY CLASS
CHECK PASSED — AND THE DIRECTOR'S KEY FELL TO TWO LEAVES**, with the statement visible in that
state. Bite: removing the statement fails assertion 3 (mutation M16); switching one check off fails
assertion 2 (M17).
