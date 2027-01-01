# Decisions made while building

Recorded instead of stopping to ask (build date 2027-01-01).

1. **No brief existed**, so `docs/brief.md` was written first, in the shape of the 23 November 2026
   briefs, with every expected value computed by an independent Python script before any code.
2. **Port 4781**, assigned by the commissioning session. Pinning it in the catalog's
   `tools/playwright-ports.json` is the catalog session's step.
3. **Pre-flight.** The hub's `CATALOG.md` and `corpus/labs.jsonl` contain no lab on hierarchical key
   assignment (the only "hierarchical" hits are crypto-lab-oram-vault's hierarchical ORAM). Related
   demos: Attribute Gate, Predicate Gate, Key Lifecycle, Envelope KMS, KDF Chain, RSA Forge (all
   answer 200 live); Circuit Gate is named in the README only, because six is the cap.
4. **Accent #7be170**, the most distant accent from a CIE76 search over every accent in the hub
   corpus plus the labs built in this container (nearest: kdm-gate #88d147, ΔE 15.3). Dark ink
   #0a2a07 (9.5:1), accent text #a6f09c (14:1). Light audit palette: accent #2a7f27 (3.7:1 against
   the bar #0b1512, white on it 5.0:1), text #1d5e1a.
5. **One poset throughout**: MacKinnon et al.'s six-class example (their Figs. 1–3), with plain
   names (Director, Finance, Research, Payroll, Audit, Lab), so that the paper's own numbers are the
   lab's test vectors and the same coalition can be carried from exhibit 02 to exhibit 04.
6. **Two published breaks reproduced.** MacKinnon et al.'s Fig. 1 break of an ad hoc assignment
   (exhibit 02 and the Challenge) and Ateniese et al.'s collusion attack on Yeh's RSA-based
   time-bound scheme (exhibit 03). Both are in the owner's library; the roadmap's "some time-bound
   schemes were broken by collusion" is the second. Yeh's original paper is not in the library, so
   the scheme is implemented exactly as Ateniese et al.'s Figure 3 describes it, and the page says so.
7. **The RSA modulus is generated in the page** by the lab's own Miller–Rabin (40 rounds, trial
   division by the first 201 primes) rather than WebCrypto's RSA key generation, because WebCrypto
   cannot take a seeded source, and the tests and shared fixtures need deterministic games. 2048 bits
   by default (about half a second in Chrome), 1024 on request; 1024 bits per Challenge game.
8. **The authority's secrets are printed** (k0, p and q, S) in each exhibit's raw data, so the
   claims suite can recompute everything; the attack functions' input types have no field for them
   (invariant 3, with a unit test).
9. **Condition (b) is shown as a table of text, not as check rows.** It is the group condition the
   lesson is about; the fixture's enforced checks are the six single-class checks, all green.
10. **Edge tokens use Atallah et al.'s extended scheme (§5)**, not the base scheme (§4), because
    only the extended scheme supports relabelling on edge deletion (§6). F = HMAC-SHA-256 and Enc =
    AES-256-GCM with a random 12-byte nonce and ℓ_i ‖ ℓ_j as associated data, so a tampered edge is
    detected. Encodings are in the brief and on the page.
11. **"Can the revoked class still derive?"** is computed: for Akl–Taylor, Finance's old key raised
    to t'_Audit / t_Finance (old) compared with the new key, with the same k0 and with a fresh one;
    for edge tokens, every t Finance could derive before is tried on every new public edge, and a
    key it already held counts if it did not change.
12. **Challenge design.** Recover, Tier A (key recovery). Three exercises — ad hoc (Payroll + Lab →
    Director, exact success 1), ad hoc over the 29 (pair, target) cases (11/29), Akl–Taylor primes
    over the same cases (0) — with primes below 256 so that every t is a safe integer on the shared
    runner's wire, and the modulus and keys as decimal strings.
13. **Further reading** is the six sources the lab teaches from: Akl–Taylor (not in the library;
    taught through MacKinnon et al.'s restatement, and the note says so — superseded by item 15), MacKinnon et al.
    (CL29130), Ateniese et al. (EP2006-0225), Atallah et al. (CL11675), RFC 2104 and SP 800-38D.
    Crampton, Martin and Wild's survey (CSFW 2006) was not in the library and not read, so it is not
    cited.
14. **Non-goals** named on the page and in the README: Ateniese et al.'s general case (seam in
    `src/hier/yeh.ts`), Atallah et al.'s shortcut edges (seam in `src/hier/abff.ts`), other
    time-bound schemes, key-indistinguishability games, attribute-based encryption.
15. **Originals read (later the same day).** The owner supplied Akl and Taylor (ACM TOCS 1983), Yeh
    (ACM CIKM 2005) and Yeh (IPL 2008); they sit in the library's "04 - Upload New Papers Here" intake
    with no Paper ID yet, so `catalogId` stays null. Akl and Taylor §3.2 contains the ad hoc
    assignment of Fig. 1, its break, Proposition 2 (the gcd condition), the prime assignment (eq. (2),
    Fig. 2) and Proposition 3; MacKinnon et al.'s §II reprints both figures and cites [1] for the
    proof. The page, README, claims, reading notes, worksheet, Challenge question and Python kit
    docstring now credit Akl and Taylor for those and MacKinnon et al. for condition (b)'s wording,
    the canonical assignment (Fig. 3) and Theorem 2. Exhibit 02's assignment labels now read "Ad hoc
    (Akl–Taylor, Fig. 1)" and "Canonical (MacKinnon et al., Fig. 3)". Further reading grows to eight
    entries (Yeh 2005 and 2008 added; the page mentions both). Details and page numbers:
    `docs/review-2027-01-01.md` (H3, "Originals") and `docs/accuracy-findings.md` rows 19–25.
16. **Yeh's scheme made generic in code, not on the page.** `src/hier/yeh.ts` now builds the keys,
    Der's exponent and Lemma 4.10's root step through hierarchy-generic helpers (`yehScheme`,
    `derExponent`, `eRoot`), and the three-class page path goes through them, so the unit suite can
    run Yeh's own six-class example on the same code. The page's hierarchy is unchanged. New
    mutations M25–M27.
