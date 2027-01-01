# Build brief — crypto-lab-key-hierarchy

Written 1 January 2027 by the building session, before any code, because this lab had no brief (the
build guide's "Labs with no brief yet" rule). It follows the shape of the 23 November 2026 briefs
(`crypto-lab-kpd-grid`'s is the model). Every fact below was checked against the primary source named
beside it; every expected value was computed independently of the lab's code, by hand or by the
brief author's Python script (`/tmp/crypto-lab-key-hierarchy/brief/compute.py`, reproduced in the
acceptance checks), never read from the implementation.

> **STATUS: READY — written and checked by the building session; the owner has not reviewed it.**

> **Correction, later on 1 January 2027 (originals read).** The owner supplied Akl and Taylor (1983) and
> Yeh (2005, 2008). The ad hoc assignment of Fig. 1, its break, the gcd condition (their Proposition 2)
> and the prime assignment (eq. (2), Fig. 2; Proposition 3) are all in Akl and Taylor §3.2; MacKinnon
> et al. reprint them. Where this brief credits MacKinnon et al. with those, or says an original was not
> read, read `docs/accuracy-findings.md` rows 1–5 and 19–25 instead. The brief is otherwise kept as
> written.

**Where this lab came from.** The owner's roadmap of labs still to build lists, as #15:
"Hierarchical key assignment (Akl–Taylor) and the published breaks of access-control schemes", with
a Master Catalog cluster of 66 papers, and notes that Attribute Gate is attribute-based encryption, a
different mechanism. Build from the canonical sources below, not from the whole cluster.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-key-hierarchy
- Short name (H1):   Key Hierarchy
- Subtitle:          Akl–Taylor · MacKinnon et al. · Atallah et al. · collusion
- One-liner:         Browser-based hierarchical key assignment — Akl–Taylor exponents over a real RSA modulus, MacKinnon et al.'s ad hoc, prime and canonical assignments, a published time-bound scheme and Atallah et al.'s edge tokens side by side, with every derivation computed, two published collusion breaks reproduced and a coalition deriving a key no member holds
- Concept to teach:  A higher class must derive every lower class's key and never the reverse. Checking that each class, alone, reaches exactly its descendants is not enough: classes can pool what they hold, and a scheme that passes every single-class check can still hand a coalition a key none of them is entitled to.
- Primitives/spec:   S. G. Akl, P. D. Taylor, ACM TOCS 1(3) 1983 (not in the library). S. J. MacKinnon, P. D. Taylor, H. Meijer, S. G. Akl, IEEE TC C-34(9) 1985 (CL29130). G. Ateniese, A. De Santis, A. L. Ferrara, B. Masucci, ACM CCS 2006 (EP2006-0225). M. J. Atallah, M. Blanton, N. Fazio, K. B. Frikken, ACM TISSEC 12(3) 2009 (CL11675). HMAC (RFC 2104, vectors RFC 4231), AES-GCM (NIST SP 800-38D).
- Level:              intermediate
- Accent (--accent): #7be170   (green; the most distant accent found by a CIE76 search over every accent in the hub's corpus plus the labs built in this container on 2026-12-31/2027-01-01: nearest are crypto-lab-kdm-gate #88d147, ΔE 15.3, and crypto-lab-mds-forge #51d147)
- Favicon emoji:     🗝️
- In scope:          see SCOPE below
- Non-goals:         see SCOPE below

About line (house style, ≤ 350 characters): "Browser-based hierarchical key assignment — Akl–Taylor exponents, MacKinnon et al.'s ad hoc, prime and canonical assignments and Atallah et al.'s edge tokens side by side, with a real RSA modulus, two published collusion breaks reproduced and a coalition deriving a key no member holds"

---

## PRE-FLIGHT (checked, not assumed)

1. The GitHub repo `systemslibrarian/crypto-lab-key-hierarchy` exists, empty, with push access.
2. The hub's `CATALOG.md` and `corpus/labs.jsonl` (clone of 2026-12-31) were searched for "Akl",
   "key assignment", "access hierarchy" and "hierarchical key": the only hits are identifiers in
   `crypto-lab-oram-vault`'s source (its "hierarchical ORAM"). No card teaches hierarchical key
   assignment.
3. Neighbours that exist and are linked, not re-taught: Attribute Gate (ABE, a different mechanism),
   Predicate Gate, Key Lifecycle (rotation of one key), Envelope KMS (KEK/DEK wrapping), KDF Chain
   (HKDF and friends), RSA Forge (RSA itself). Circuit Gate was also checked; six related labs is
   the cap, so it is named in the README only.
4. Port 4781, assigned by the commissioning session (pinning it in `tools/playwright-ports.json`
   is the catalog session's step).

---

## SOURCES AND WHAT EACH IS FOR

| Paper ID | Title | Year | Venue | DOI | Read |
|---|---|---|---|---|---|
| — (not in library) | Cryptographic solution to a problem of access control in a hierarchy | 1983 | ACM TOCS 1(3):239–248 | 10.1145/357369.357372 | not read (ACM DL refused the fetch); taught only as MacKinnon et al. §II restate it |
| CL29130 | An Optimal Algorithm for Assigning Cryptographic Keys to Control Access in a Hierarchy | 1985 | IEEE TC C-34(9):797–802 | 10.1109/tc.1985.1676635 | §I–III and Figs. 1–3 |
| EP2006-0225 | Provably-secure time-bound hierarchical key assignment schemes | 2006 | ACM CCS 2006, pp. 288–297 | 10.1145/1180405.1180441 | the full version in the library: §4.2, Lemma 4.10, Figs. 3 and 4 |
| CL11675 | Dynamic and Efficient Key Management for Access Hierarchies | 2009 | ACM TISSEC 12(3) | 10.1145/1455526.1455531 | §4 (base scheme), §5 (extended scheme), §6 (dynamic changes) |
| — | HMAC: Keyed-Hashing for Message Authentication (RFC 2104); vectors RFC 4231 | 1997 / 2005 | RFC | 10.17487/RFC2104 | RFC 4231 test cases 6 and 7 |
| — | NIST SP 800-38D (GCM) | 2007 | NIST | 10.6028/NIST.SP.800-38D | the mode; vector: GCM specification (McGrew–Viega) Test Case 16 |

The journal version of Ateniese et al. (J. Cryptology 25(2), 2012, doi:10.1007/s00145-010-9094-6)
was fetched and checked: it does NOT contain the attack on Yeh's scheme, so the lab cites the CCS
2006 version (whose abstract, in OpenAlex, says it proves "a recently proposed scheme is insecure
against collusion attacks") and the section numbers of the full version the library holds.
Yeh's original (ACM CIKM 2005, pp. 285–286, doi:10.1145/1099554.1099629) is not in the library;
the lab implements Yeh's scheme exactly as Ateniese et al.'s Figure 3 describes it and says so.

---

## FACTS (write tests from these, not from your code)

1. **Akl–Taylor** (as MacKinnon et al. §II restate [1]): the authority picks an RSA modulus M = pq
   (p, q secret) and a secret k0; each class i gets a public integer t_i with
   t_j | t_i ⇔ class i is below (or equal to) class j; K_i = k0^{t_i} mod M. A class j above i
   derives K_i = K_j^{t_i/t_j} mod M. Deriving upwards would need a root modulo M.
2. **The collusion break** (MacKinnon et al. §II, Fig. 1): an ad hoc choice of t_i can satisfy the
   divisibility condition and still let classes combine keys. With the Fig. 1 assignment (top 1,
   middles 2 and 3, leaves 4, 6, 9), users with K_i = k0^4 and K_j = k0^9 compute
   K_i^{−2}·K_j = k0^{−8}·k0^9 = k0 (mod M) "and hence compute all the keys in the system".
   A coalition can compute k0^g for g = gcd of its t's (extended Euclid, negative powers by modular
   inverse), so it derives K_x exactly when g | t_x. MacKinnon et al.'s condition (b):
   gcd_{j ≱ i} t_j ∤ t_i for every i.
3. **Akl–Taylor's prime assignment** (MacKinnon et al. eq. (2), Fig. 2): distinct primes p_j,
   t_i = Π_{j ≰ i} p_j. Fig. 2's values: primes top 2, middles 3 and 5, leaves 7, 11, 13; t = 1,
   2·5·13, 2·3·7, 2·3·5·11·13, 2·3·5·7·13, 2·3·5·7·11.
4. **Canonical assignment** (MacKinnon et al. §III, Fig. 3): decompose the poset into chains, give
   each chain a prime p, the m-th node from the top of a chain gets n_i = p^m, and
   t_i = lcm_{j ≰ i} n_j. Fig. 3's values: top n=2 t=1; middles n=4 t=2·3·5 and n=3 t=8; leaves
   n=8 t=4·9·5, n=9 t=8·3·5, n=5 t=8·9.
5. **Yeh's time-bound scheme** (Ateniese et al. Fig. 3): n = pq; per class u a public e_u and secret
   d_u = e_u^{−1} mod φ(n); per time period t a public g_t and secret h_t = g_t^{−1} mod φ(n);
   k_u = k0^{Π_{v∈A_u} d_v} (A_u: the classes u can access, u included); a user of class u for
   the time sequence λ holds s_{u,λ} = k_u^{Π_{r∈λ} h_r}; the key of class u at time t is
   k_{u,t} = k_u^{h_t}; Der: k_{v,t} = s_{u,λ}^{Π_{w∈A_u∖A_v} e_w · Π_{r∈λ, r≠t} g_r}.
6. **The attack** (Ateniese et al. §4.2, hierarchy of their Fig. 4: u and v above w): user A in
   class u for (t1, t2), user B in class v for (t2, t3), gcd(e_u, g_{t3}) = 1. β = k_{u,t2},
   α = s_{v,(t2,t3)}^{e_v}; then β^{e_u} = α^{g_{t3}}, and Lemma 4.10 (extended Euclid:
   a·e_u + b·g_{t3} = 1, γ = β^b·α^a) gives γ^{e_u} = α, so k_{u,t3} = γ^{g_{t2}} — a key of class u
   in a period no member of class u in the coalition was given.
7. **Atallah et al. extended scheme** (§5): per class a secret S_i and public label ℓ_i;
   t_i = F_{S_i}(0‖ℓ_i), k_i = F_{S_i}(1‖ℓ_i); per edge (i, j): r_ij = F_{t_i}(ℓ_j),
   y_ij = Enc_{r_ij}(t_j‖k_j). Derivation walks the path, decrypting one edge at a time. §6: deleting
   an edge relabels the descendants of its head (new keys, same S), adding a node adds its edges;
   no private information is redistributed. Proved secure against collusion from PRFs (§5).

---

## SCOPE

In scope, as exhibits in this order (one poset throughout, MacKinnon et al.'s six-class example,
with plain names: Director above Finance and Research; Finance above Payroll and Audit; Research
above Audit and Lab):

1. **Keys down, never up.** Plain intro; a real RSA modulus generated in the page (own Miller–Rabin
   prime generation from `crypto.getRandomValues`, 2048 bits by default); Akl–Taylor's prime
   assignment; pick "you are" and "you want": derivation computed and compared with the authority's
   key, upward refused because t_target/t_you is not an integer; the full 6×6 matrix of attempts
   against the poset.
2. **Two classes, one key.** MacKinnon et al.'s three assignments (ad hoc Fig. 1, primes Fig. 2,
   canonical Fig. 3); every single-class check; a coalition of the reader's choice attacks a target
   by the gcd route, computed; every pair of classes against every target neither may derive, as a
   grid. The §4.1d fixture lives here.
3. **Keys that expire.** Yeh's time-bound scheme over a real modulus (p, q known to the authority);
   each subscriber's own keys; Ateniese et al.'s collusion reproduced step by step.
4. **Edge tokens.** Atallah et al.'s extended scheme with F = HMAC-SHA-256 and Enc = AES-256-GCM;
   public labels and edge values; derivation walked edge by edge; a tampered edge refused; the
   exhibit-02 coalition gets nothing extra; storage compared with Akl–Taylor.
5. **Adding a class, revoking an edge.** Both schemes, computed: which keys change, which secrets
   must be redistributed, how many public values change, and whether the revoked class can still
   derive with what it already holds.
6. **Challenge** (Recover, Tier A).

Non-goals (named on the page and in the README): the original Akl–Taylor paper's own prose (not in
the library), time-bound schemes other than Yeh's, Ateniese et al.'s general case of the attack
(δ = gcd(e_u, g_t′) > 1; an extension seam), Atallah et al.'s shortcut edges and dimension
reduction, key-indistinguishability games, attribute-based encryption (Attribute Gate), production
key management.

---

## SECURITY / CORRECTNESS INVARIANTS

1. Every random value (primes, k0, exponents, S_i, labels, nonces) comes from
   `crypto.getRandomValues`; tests inject a seeded source through an interface and a test asserts
   the default is the cryptographic one.
2. Every "derives / refused" verdict comes from running the derivation and comparing its output
   with the authority's key — never from the divisibility rule or reachability alone; the rule is
   shown beside.
3. Every coalition result uses only the coalition's keys and public values (the attack functions'
   input types have no field for k0, φ(n), d or h).
4. Modular inverses are computed and checked (x·x⁻¹ ≡ 1); a non-invertible value fails closed.
5. An edge value that fails AES-GCM authentication stops the derivation and says so.

If an invariant conflicts with a feature, the invariant wins.

---

## ARCHITECTURE

`src/hier/poset.ts` (the poset, descendants, assignments), `src/hier/bigmath.ts` (modpow, egcd,
inverse, Miller–Rabin, RSA modulus), `src/hier/akl.ts` (keys, derivation, conditions),
`src/hier/collusion.ts`, `src/hier/yeh.ts`, `src/hier/abff.ts` (HMAC, AES-GCM, edges),
`src/hier/dynamic.ts`; `src/challenge/`; UI in `src/ui/`. Pure modules without DOM under
`src/hier/`.

---

## UI AND VISUAL SEMANTICS

§3 of the template. The poset is drawn as an SVG Hasse diagram with each node's t; state never by
colour alone (icon + text + colour). A forbidden key derived is an ALARM even though the arithmetic
"succeeded"; a coalition stopped at k0^g is a pass. Stacks below 640 px. Plain-language intro before
any number.

---

## EDGE CASES (each fails closed and teaches via its message)

- Upward or sideways derivation in Akl–Taylor: refused, "t_target / t_you is not an integer".
- A coalition of fewer than two classes: refused. A coalition member that may derive the target on
  its own: "not a collusion — X may derive it alone".
- A non-invertible key or exponent: refused with the reason.
- A tampered edge value: AES-GCM rejects it; no key is produced.
- Yeh: parameters with gcd(e_u, g_{t3}) ≠ 1 are redrawn (the basic attack's precondition), stated.

---

## EXTENSION SEAMS (shape now, do not build)

Ateniese et al.'s general case (δ > 1) in `src/hier/yeh.ts`; Atallah et al.'s shortcut edges in
`src/hier/abff.ts`. Marked `// [extension] point`, named on the page as not built.

---

## ACCEPTANCE CHECKS — expected outcomes, derived independently of any implementation

Brief author's computation (Python, from the definitions above):

**A. Paper values.** Fig. 1 t = (Director 1, Finance 2, Research 3, Payroll 4, Audit 6, Lab 9).
Fig. 2 t = (1, 130, 42, 4290, 2730, 2310). Fig. 3 t = (1, 30, 8, 180, 120, 72). All three satisfy
condition (a). Condition (b) fails on Fig. 1 for Director, Finance, Research and Audit (gcd 1) and
holds on Figs. 2 and 3 for every class (gcds: Fig. 2 Director 2, Finance 6, Research 10, Payroll 42,
Audit 330, Lab 130; Fig. 3 2, 4, 6, 8, 36, 30).

**B. Hand-checkable KAT** (M = 61·53 = 3233, k0 = 7, Fig. 1): K = (7, 49, 343, 2401, 1261, 2534);
K_Payroll^{−2}·K_Lab mod 3233 = 7 = k0. **Mid-size KAT** (M = 1009·1013 = 1022117, k0 = 5):
Fig. 2 K = (5, 710830, 12808, 342570, 15984, 848878); Fig. 3 K = (5, 290239, 390625, 280108,
237878, 963700).

**C. The pair grid.** Pairs of distinct classes × targets that neither member may derive on its
own: 29 cases. Fig. 1: the gcd route derives the target in 11 of them (including Payroll+Lab →
Director, and Finance+Research → Director); the count is 11 for every ad hoc assignment of the
shape (1, a, b, a², ab, b²) checked (a, b = 2, 3; 5, 7; 11, 2; 251, 241). Figs. 2 and 3: 0 of 29.

**D. Yeh toy KAT** (p = 1019, q = 1031, n = 1050589; e_u = 7, e_v = 11, e_w = 13; g = 17, 19, 23,
29 for t1..t4; k0 = 3): k_u = 44319, k_v = 544496, k_w = 544428; β = 345545, α = 330790,
a = 10, b = −3, γ = 581059, γ^{g_2} = 486133 = k_{u,t3}.

**E. HMAC-SHA-256** RFC 4231 test cases 6 and 7 (131-byte keys: more than one block):
60e43159…0ee37f54 and 9b09ffa7…5c3a35e2. **AES-256-GCM** GCM-specification Test Case 16 (60-byte
plaintext, 20-byte AAD): C‖T = 522dc1f0…bcc9f662 ‖ 76fc6ece0f4e1768cddf8853bb2d551b (cross-checked
with OpenSSL through Python's `cryptography`).

**F. Edge-token fixture** (S_i = byte (i+1) ×32, ℓ_i = byte (0x10+i) ×16, i in the order Director,
Finance, Research, Payroll, Audit, Lab; encodings below): t_Director = 4eb33827…2793d315,
k_Payroll = 70b30a7d…0e5534cf, and y(Director→Finance) with a zero nonce =
000000000000000000000000 12d721bd…b90d06 (92 bytes).

**G. Dynamic changes.** Add "Archive" below Research: Akl–Taylor primes change t (so re-issue the
key) of exactly Finance, Payroll, Audit, Lab; Atallah et al.: one new edge, no existing key or
secret changes. Revoke Finance→Audit: Akl–Taylor changes only t_Finance (130 → 1430), and with the
same k0 Finance's old key still derives Audit's key (2730/130 = 21) — revocation fails until k0 is
replaced and all six keys re-issued; Atallah et al.: Audit is relabelled (one key changes), the
edge Research→Audit is recomputed, the deleted edge removed, no secret redistributed, and
Finance's old material no longer derives Audit's key.

**H. Challenge exact success** (worked program: gcd route): `ad-hoc` (outer leaves → Director) 1;
`ad-hoc-any` (uniform over the 29 cases of C) 11/29; `akl-taylor` (same cases, prime assignment)
0. The control (a member's own key) never wins.

**Mutations** (each must break the mechanism behind a verdict): derivation exponent t_j/t_i
inverted; Bézout coefficient sign flipped; gcd replaced by min; prime assignment multiplying primes
of classes below instead of not below; Yeh's h_t not inverted; γ raised to g_{t3} instead of g_{t2};
HMAC label bit 0/1 swapped; AES-GCM AAD dropped on decrypt; relabelling skipped on edge deletion;
the negative-claim text removed; a check inside the fixture switched off.

**Fail-closed named tests:** each EDGE CASE above; invariants 3 and 4.

### Encodings

Integers are big-endian; keys are shown in hex. HMAC inputs: t_i = HMAC-SHA-256(S_i, 0x00‖ℓ_i),
k_i = HMAC-SHA-256(S_i, 0x01‖ℓ_i), r_ij = HMAC-SHA-256(t_i, ℓ_j). Edge value:
y_ij = nonce(12 bytes) ‖ AES-256-GCM_{r_ij}(nonce, t_j‖k_j, AAD = ℓ_i‖ℓ_j) (64-byte plaintext,
16-byte tag). S_i and t_i, k_i are 32 bytes; ℓ_i 16 bytes.

---

## NEGATIVE CLAIM (§4.1d)

Claim, scoped to the construction on the page: **"Passing every single-class check — each class
derives exactly its descendants — does not make an Akl–Taylor assignment collusion-resistant: on
MacKinnon et al.'s Fig. 1 assignment, Payroll and Lab together compute the Director's key."**

Evidence fixture: exhibit 02, assignment "Ad hoc (Fig. 1)", coalition Payroll + Lab, target
Director. Every enforced single-class check is green; the verdict reads
`EVERY CLASS CHECK PASSED — AND THE DIRECTOR'S KEY FELL TO TWO LEAVES`; the statement is visible in
that state. Bite: delete the statement → assertion 3 fails; switch a check in the fixture off →
assertion 2 fails.

---

## CARD METADATA TO REPORT BACK (for the catalog session; do not edit the catalog yourself)

Title: Key Hierarchy. Subtitle as above. Suggested category: KEY MANAGEMENT / ACCESS CONTROL
(nearest existing: KEY EXCHANGE). Level: intermediate. Chips: only what the source implements
(Akl–Taylor, RSA modulus, HMAC-SHA-256, AES-256-GCM). Accent #7be170.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
