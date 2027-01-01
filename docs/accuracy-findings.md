# Accuracy findings

Checked 2027-01-01 against the sources read for this lab. Each finding names the source section
and its disposition.

| # | Claim on the page | Source checked | Finding | Disposition |
|---|---|---|---|---|
| 1 | Akl–Taylor: K_i = k0^{t_i} mod M, t_j \| t_i exactly when i is below j, derivation K_j^{t_i/t_j} | MacKinnon et al. §II (restating [1]) | Matches; MacKinnon et al. write the condition as "t_j \| t_i if and only if U_i ≤ U_j" | No change |
| 2 | Fig. 1's break K_i^−2·K_j = k0 for t = 4 and 9, "and hence compute all the keys in the system" | MacKinnon et al. §II, Fig. 1 | Matches the paper's equation and wording | No change |
| 3 | Fig. 2 t values and primes | MacKinnon et al. Fig. 2 | Matches: 2·5·13, 2·3·7, 2·3·5·11·13, 2·3·5·7·13, 2·3·5·7·11 | Unit KAT |
| 4 | Fig. 3 canonical n and t | MacKinnon et al. Fig. 3, §III | Matches: n = 2, 4, 3, 8, 9, 5; t = 1, 2·3·5, 8, 4·9·5, 8·3·5, 8·9 | Unit KAT |
| 5 | Condition (b): gcd over classes not ≥ i does not divide t_i | MacKinnon et al. §II (b) | Matches | No change |
| 6 | Yeh's scheme (Gen, Der) | Ateniese et al. full version Fig. 3 | Implemented as written; A_u is the set of classes u may access, u included (the only reading under which Der is correct; checked by the unit KAT) | No change |
| 7 | The attack: β = k_{u,t2}, α = s_{v,(t2,t3)}^{e_v}, γ = β^b α^a, k_{u,t3} = γ^{g_{t2}} | Ateniese et al. §4.2, Lemma 4.10 | Matches; the basic case needs gcd(e_u, g_{t3}) = 1, which distinct prime exponents guarantee | No change |
| 8 | "Yeh … claimed his scheme resisted collusion" | Ateniese et al. §1 ("who claimed his scheme to be secure against collusive attacks") | Matches | No change |
| 9 | Tzeng's, Chien's and Huang–Chang's time-bound schemes broken by collusion | Ateniese et al. §1 | Matches their account; those attack papers were not read and are not cited | No change |
| 10 | The CCS 2006 version contains the attack | OpenAlex abstract of doi:10.1145/1180405.1180441 | "We first prove that a recently proposed scheme is insecure against collusion attacks" | Cite CCS 2006 |
| 11 | The journal version | J. Cryptology 25(2), 2012 (fetched) | Does not contain the attack on Yeh | Not cited |
| 12 | Atallah et al. extended scheme and edge deletion by relabelling | Atallah et al. §5, §6 | Matches; the page's encodings (0x00/0x01 tags, AAD) are this lab's concrete choices for F and Enc and are stated as such | No change |
| 13 | "Proved secure against any coalition" (edge tokens) | Atallah et al. abstract and §5 | The paper states provable security against collusion from PRFs (and the cipher); the page adds that its own search is evidence, not the theorem | No change |
| 14 | Akl–Taylor's original paper | — | Not in the library; the ACM DL refused an automated fetch. Taught only as MacKinnon et al. restate it, stated on the page and in the reading note | Blocked (owner may supply the paper) |
| 15 | "Deleting an edge … ensure that v_i and its ancestors can no longer have access" (the ex-member problem) | Atallah et al. TISSEC 2009 §6 (Master Catalog alternate of CL11675, reread 2027-01-01) | Ancestors with another route keep access: the Director reaches Audit through Research after Finance → Audit is deleted. The page now shows this computed | Review H1 |
| 16 | A departing user | Atallah et al. §6, "User revocation" | Two approaches: re-issue the secrets of the rest of the class and relabel below, or one node per user. Described on the page as not built | Review H1 |
| 17 | F and Enc | Atallah et al. §4 (Def. 4.1), §5 (Def. 5.1, Thm 5.3) | Abstract PRF and semantically secure cipher; t = F_S(0‖ℓ), k = F_S(1‖ℓ). The page now says HMAC, AES-GCM, the byte encoding of 0/1, the nonce and the AAD are the lab's choices. Thm 5.3 is stated for DAGs | Review H3 |
| 18 | The Master Catalog's primary CL11675 file | — | It is the CCS 2005 conference paper (Atallah, Frikken, Blanton), whose dynamic section is §5.1 and whose scheme has no encrypted edges. The lab's section numbers are the journal version's (the catalog's alternate file) | Recorded; no page change |

