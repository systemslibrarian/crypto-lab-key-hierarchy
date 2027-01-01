# Key Hierarchy

**Akl–Taylor · MacKinnon et al. · Atallah et al. · collusion**

Browser-based hierarchical key assignment — Akl–Taylor exponents over a real RSA modulus, MacKinnon et al.'s ad hoc, prime and canonical assignments, a published time-bound scheme and Atallah et al.'s edge tokens side by side, with every derivation computed, two published collusion breaks reproduced and a coalition deriving a key no member holds

## What It Is

An organisation sorts its data into security classes that form a hierarchy (a partially ordered set): the Director may read everything, Finance reads Payroll and Audit, Research reads Audit and the Lab. Each class encrypts under its own key. A *hierarchical key assignment* lets a higher class derive every lower class's key from its own — and must never let a lower class, or a group of lower classes, derive a higher one.

- **Akl–Taylor** (ACM TOCS 1983, taught as MacKinnon et al. §II restate it): an RSA modulus M = p·q, a secret k0, a public integer t_i per class with t_j | t_i exactly when class i is below class j, and keys K_i = k0^{t_i} mod M. A class derives K_i = K_j^{t_i/t_j}; going up needs a root modulo M.
- **MacKinnon, Taylor, Meijer and Akl** (IEEE TC 1985): an ad hoc t can pass every single-class check and still let two classes combine keys — their Fig. 1 example K_Payroll^−2·K_Lab = k0. Their condition (b): the gcd of the t of every class that may not read i must not divide t_i. Akl–Taylor's prime assignment (Fig. 2) and their canonical assignment (Fig. 3) satisfy it.
- **Yeh's time-bound scheme** (ACM CIKM 2005), implemented exactly as **Ateniese, De Santis, Ferrara and Masucci** (ACM CCS 2006) describe it, and their collusion attack: two subscribers combine their secrets by extended Euclid into a key neither was given.
- **Atallah, Blanton, Fazio and Frikken** (ACM TISSEC 2009), extended scheme: per class a secret S and public label ℓ; t = HMAC-SHA-256(S, 0x00‖ℓ), k = HMAC-SHA-256(S, 0x01‖ℓ); per edge i → j a public token nonce ‖ AES-256-GCM_r(nonce, t_j‖k_j, AAD = ℓ_i‖ℓ_j) with r = HMAC-SHA-256(t_i, ℓ_j).

What is real: RSA moduli from two random primes (Miller–Rabin, 40 rounds) drawn with `crypto.getRandomValues`; every key, derivation and attack computed with exact BigInt arithmetic; HMAC and AES-GCM from WebCrypto; every "derives / refused" verdict from running the derivation and comparing with the authority's key. What is modelled: the organisation and the subscribers, and the keys themselves (numbers, not keys to any stored data). The authority's secrets (k0, p, q, S) are printed so the arithmetic can be checked. **Not production software — a teaching demo.**

Attribution: Akl–Taylor is taught as MacKinnon et al. §II restate it and Yeh's scheme as Ateniese et al.'s Fig. 3 describes it; neither original was read. Atallah et al. leave F and Enc abstract (a pseudorandom function and a semantically secure cipher), so HMAC-SHA-256, AES-256-GCM, the one-byte 0x00/0x01 prefixes, the nonce and the associated data are this lab's concrete choices. The code refuses a "may read" graph with a cycle, a self-loop, a dangling or repeated edge, or a duplicate name before it assigns any t.

Encodings: big integers are big-endian and shown in hex on the page (decimal strings in the Challenge); HMAC inputs and edge tokens as above, with S, t and k 32 bytes, labels 16 bytes and nonces 12 bytes.

## Exhibits

1. **Keys down, never up** — a fresh 2048-bit (or 1024-bit) RSA modulus made in your browser; Akl–Taylor's prime assignment; pick who you are and whose key you want: the derivation computed and compared with the authority's key, upward refused; every class against every class.
2. **Two classes, one key** — MacKinnon et al.'s three assignments for the same hierarchy; every single-class check; a coalition of your choice attacks a key by extended Euclid; condition (b) for every class; every pair against every target (Fig. 1: 11 of 29 forbidden keys derived; Figs. 2 and 3: none). The negative-claim fixture: **EVERY CLASS CHECK PASSED — AND THE DIRECTOR'S KEY FELL TO TWO LEAVES**.
3. **Keys that expire** — Yeh's time-bound scheme over the page's modulus; Alice (Sports, weeks 1–2) and Bob (Business, weeks 2–3) each derive exactly their subscription; Ateniese et al.'s attack, step by step, gives Sports in week 3.
4. **Edge tokens** — Atallah et al.'s scheme: public labels and edge values, a derivation walked edge by edge, a tampered edge rejected by AES-GCM, exhibit 02's coalition reaching nothing, and storage compared with Akl–Taylor.
5. **Adding and revoking** — add a class or revoke an edge in both schemes: which keys change, which secrets are handed out again, how many public values change, and whether the class that lost access can still derive (Akl–Taylor with the same k0: yes). Who keeps Audit's key, each class tried with its own key: only Finance loses it, because the Director still has the route through Research. Key epochs: one AES-256-GCM record under Audit's old key and one under its new key; the old record still opens with the key Finance kept, the new one does not. Deleting an edge is not removing a person, and old data is not re-encrypted.
6. **Challenge** — `def recover(oracle) -> dict:` in Python: as a coalition of two classes, derive a key neither may read, against an ad hoc assignment and against Akl–Taylor's primes.

## When to Use It

- To see how one secret and public exponents encode a whole hierarchy, and why deriving upward means taking a root modulo M.
- To watch a scheme pass every check made one class at a time and still fall to a coalition.
- To compare exponent-based and edge-based key assignment on storage and on change.
- **Do NOT** read "no pair breaks it" in the grid as a proof: the page tries the gcd route, and security beyond it rests on RSA-type assumptions the page cannot show.
- **Do NOT** read a revocation as erasing anything: a class keeps every key it derived before the change, and data written before it stays readable to that class until it is re-encrypted.
- **Do NOT** use this code to manage real keys: no authentication of the authority, no storage protection, and the secrets are printed on the page.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-key-hierarchy/

Generate a modulus and derive keys down the hierarchy; pick a coalition and watch it reach the Director under the ad hoc assignment and stop under the primes; let two subscribers break a time-bound scheme; walk and tamper with edge tokens; revoke an edge in both schemes; write a Python coalition attack in the Challenge.

## What Can Go Wrong

A higher class must derive every lower class's key and never the reverse. Checking that each class, alone, reaches exactly its descendants is not enough: classes can pool what they hold, and a scheme that passes every single-class check can still hand a coalition a key none of them is entitled to.

## Real-World Usage

- Akl and Taylor (1983) introduced cryptographic key assignment for access hierarchies; MacKinnon et al. (1985) showed the collusion weakness of ad hoc exponents and gave the canonical assignment.
- Ateniese et al. (2006) list several time-bound schemes of the early 2000s broken by collusion (Tzeng's, Chien's, Huang–Chang's) and break Yeh's, then give provably secure constructions.
- Atallah et al. (2009) give a scheme built from pseudorandom functions with public edge values, proved secure against collusion, with changes handled locally.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-key-hierarchy/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first, port 4781)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 54 tests in 5 files** — paper values (MacKinnon et al.'s Fig. 2 t = 1, 130, 42, 4290, 2730, 2310 and Fig. 3 n and t; condition (b) and its gcds), hand-checkable and mid-size Akl–Taylor KATs (M = 3233, k0 = 7: K = 7, 49, 343, 2401, 1261, 2534; M = 1009·1013), the paper's break K_Payroll^−2·K_Lab = k0, the 29-case pair grid (11 / 0 / 0) over a real 512-bit modulus, Yeh's scheme and Ateniese et al.'s attack over a toy modulus (β = 345545, α = 330790, γ = 581059, k_{u,3} = 486133) and a fresh one, HMAC-SHA-256 against RFC 4231 test cases 6 and 7 and AES-256-GCM against the GCM specification's Test Case 16, an edge-token fixture from the brief author's Python, tampered edges, coalition closure, adding and revoking in both schemes, Miller–Rabin and modulus generation, every fail-closed path, invariant 3, the randomness pin, the Challenge game, the shared fixtures and the reading list; and the 2027-01-01 review's routes, key epochs (old and new AES-GCM records) and malformed partial orders.
- **Native Python kit: 15 tests**, on Python 3 and Python 3.14 — an independent implementation of the game; the paper's toy values and nine of the page's games replayed through the kit's programs; the worked program and control; an oracle that offers `collude` and nothing else in a separate process; caught misuse; answers sent as on the page; async programs; the 4-second limit; the `run_game.py` command.
- **Playwright: 28 tests** — 4 accessibility-gate drives and 24 claims tests: nine displayed-claim tests that re-derive the page from the evidence it publishes (every key with the test's own BigInt arithmetic, every matrix cell against the hierarchy, the negative-claim fixture, the pair grid for all three assignments, Ateniese et al.'s attack from the published p and q, every HMAC and AES-GCM step with node:crypto, both dynamic changes, the review's key epochs and routes re-opened with node:crypto, and the review's scope notes), the reading section, and 14 on the Challenge's identity, exact runs, fail-closed paths, lifecycle, sharing and accessibility states.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build; publish request 2 tests; runner pin 6 tests.
- **Mutation ledgers: 34 of 34 killed** — 24 in `scripts/mutate.mjs` (derivation exponent inverted, Bézout signs flipped, gcd replaced by min in condition (b), the prime assignment over the wrong classes, Yeh's h_t not inverted, γ raised to the wrong g, Der's class exponent wrong, HMAC tags swapped, AES-GCM associated data dropped, the edge key from the wrong label, relabelling skipped on revocation, the canonical chains off by a power, Miller–Rabin never rejecting, a member who may read the target accepted as a coalition, a displayed key off by one, both §4.1d bites, an accessibility bite, and six from the 2027-01-01 review: the ex-member handed the new key, routes walked on the old public values, the retained Akl–Taylor key derived with the new t, a cycle accepted, and the two new notes dropped) and 10 in `mutations/check-student-challenge.mjs` (inverted scorer, a second call, an argument accepted, the ad hoc assignment dealt for Akl–Taylor, a target the coalition may read, the wrong class's key scored, sticky failure, any answer, an answer before a call, the game ignoring its random source). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.
- **Size budget** — initial JS 20.6 kB and CSS 5.5 kB gzip; the Challenge, its kit and the Python loader are deferred chunks with their own caps.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> Passing every single-class check — each class derives exactly the classes below it — does not make an Akl–Taylor assignment collusion-resistant. On MacKinnon et al.'s Fig. 1 assignment, Payroll and Lab together compute the Director's key, and with it every key in the hierarchy.

Evidence fixture (exhibit 02, assignment "Ad hoc (Fig. 1)", coalition Payroll + Lab, target Director): all six single-class checks green (36 of 36 derivations as the hierarchy says), extended Euclid gives (−2)·4 + 1·9 = 1, and K_Payroll^−2·K_Lab equals the Director's key — **EVERY CLASS CHECK PASSED — AND THE DIRECTOR'S KEY FELL TO TWO LEAVES**.

## Notes on the brief

This lab had no brief; the building session wrote [docs/brief.md](docs/brief.md) before any code. Decisions made while building are in [docs/decisions.md](docs/decisions.md), the outside review of 2027-01-01 and what changed in [docs/review-2027-01-01.md](docs/review-2027-01-01.md), accuracy findings in [docs/accuracy-findings.md](docs/accuracy-findings.md), and DOI checks in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

A 2048-bit modulus takes well under a second to generate in the page (two 1024-bit primes); every derivation and attack is a handful of modular powers. The Challenge draws a fresh 1024-bit modulus per game.

## Non-goals

The original Akl–Taylor paper's own prose (not in the library this lab was built from), time-bound schemes other than Yeh's, Ateniese et al.'s general case of the attack (a shared factor in the exponents), Atallah et al.'s shortcut edges and dimension reduction, key-indistinguishability games, attribute-based encryption (see Attribute Gate; Circuit Gate and Predicate Gate are its neighbours) and production key management.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The scheme.** Selim G. Akl and Peter D. Taylor, “Cryptographic solution to a problem of access control in a hierarchy,” ACM Transactions on Computer Systems 1(3), 1983, pp. 239–248. [doi:10.1145/357369.357372](https://doi.org/10.1145/357369.357372). Keys down, never up: The scheme the exhibit runs: one secret k0, a public integer t for each class, and the key k0^t modulo an RSA modulus, so that a class derives a lower key by raising its own to a whole-number power. Read here through MacKinnon et al.’s restatement. Challenge: The prime assignment of the third exercise, under which every outsider’s t carries the target’s prime and the gcd never divides.
- **The collusion break and the canonical assignment.** Stephen J. MacKinnon, Peter D. Taylor, Henk Meijer and Selim G. Akl, “An Optimal Algorithm for Assigning Cryptographic Keys to Control Access in a Hierarchy,” IEEE Transactions on Computers C-34(9), 1985, pp. 797–802. [doi:10.1109/tc.1985.1676635](https://doi.org/10.1109/tc.1985.1676635). Keys down, never up: Their Fig. 2 is the prime assignment this exhibit uses: each class’s t multiplies the primes of the classes not below it, so t_holder divides t_target exactly when the target is below the holder. Two classes, one key: Section II shows that an ad hoc t can satisfy the divisibility rule and still let users combine keys, with the Fig. 1 example K_i^−2·K_j = k0, and states condition (b) on the gcd of the outsiders’ t. Section III builds the canonical assignment of Fig. 3 from chains of prime powers. Challenge: The attack the game asks for: a coalition combines its keys by extended Euclid into k0 to the power gcd of its t, and wins exactly when that gcd divides the target’s t.
- **A time-bound scheme broken.** Giuseppe Ateniese, Alfredo De Santis, Anna Lisa Ferrara and Barbara Masucci, “Provably-secure time-bound hierarchical key assignment schemes,” ACM CCS 2006, pp. 288–297. [doi:10.1145/1180405.1180441](https://doi.org/10.1145/1180405.1180441). Keys that expire: Section 4.2 of the full version describes Yeh’s RSA-based time-bound scheme (their Fig. 3) and breaks it: two subscribers in different classes and overlapping weeks combine their secrets by extended Euclid (their Lemma 4.10) into a key neither was given. The paper then gives provably secure constructions.
- **Edge tokens.** Mikhail J. Atallah, Marina Blanton, Nelly Fazio and Keith B. Frikken, “Dynamic and Efficient Key Management for Access Hierarchies,” ACM Transactions on Information and System Security 12(3), 2009, pp. 1–43. [doi:10.1145/1455526.1455531](https://doi.org/10.1145/1455526.1455531). Edge tokens: Section 5’s scheme: a secret and a public label per class, t and k derived from them with a pseudorandom function, and a public encrypted token on every edge. Section 5 proves it secure against collusion from the pseudorandom function and the cipher. Adding and revoking: Section 6 handles changes: deleting an edge relabels the classes below it, so their keys change while their secrets do not, and adding a class adds its edges. No secret is handed out again.
- **HMAC.** H. Krawczyk, M. Bellare and R. Canetti, “HMAC: Keyed-Hashing for Message Authentication,” RFC 2104, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). Edge tokens: The pseudorandom function F in the edge tokens; the page checks it against RFC 4231’s test cases with a key longer than a block.
- **GCM.** Morris J. Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). Edge tokens: The cipher Enc that protects each edge token; an edge that fails GCM’s authentication tag stops the derivation.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Attribute Gate](https://systemslibrarian.github.io/crypto-lab-attribute-gate/)
- [Predicate Gate](https://systemslibrarian.github.io/crypto-lab-predicate-gate/)
- [Key Lifecycle](https://systemslibrarian.github.io/crypto-lab-key-lifecycle/)
- [Envelope KMS](https://systemslibrarian.github.io/crypto-lab-envelope-kms/)
- [KDF Chain](https://systemslibrarian.github.io/crypto-lab-kdf-chain/)
- [RSA Forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

Kind **Recover**, level Intermediate. Your program calls `oracle.collude()` once and returns `{"key": str}`:

- **Ad hoc, Payroll + Lab against the Director:** gcd(a², b²) = 1 gives k0 itself — success 1.
- **Ad hoc, any two classes and any key neither may read:** the gcd divides in 11 of the 29 cases — success 11/29.
- **Akl–Taylor primes, the same cases:** the gcd never divides — success 0.

Download `key-hierarchy-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
