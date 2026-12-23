# crypto-lab-frodo-vault

## What It Is

FrodoKEM is a post-quantum Key Encapsulation Mechanism (KEM) built on the plain Learning With Errors (LWE) problem — no ring or module structure. Unlike ML-KEM (FIPS 203), which gains speed from structured polynomial arithmetic, FrodoKEM relies only on the most conservative lattice hardness assumption: unstructured LWE, introduced by Regev (2005). This demo runs the **ephemeral FrodoKEM variant (eFrodoKEM)** — genuine key generation, encapsulation, and decapsulation from [liboqs](https://github.com/open-quantum-safe/liboqs) (the Open Quantum Safe project), compiled to WebAssembly via [`@oqs/liboqs-js`](https://www.npmjs.com/package/@oqs/liboqs-js) — for all three security levels (640, 976, 1344; ISO/IEC 18033-2:2006/Amd 2:2026 standardizes only the 976 and 1344 sets, so 640 is shown for comparison), plus real ML-KEM-768 for the hybrid walkthrough. For a changed ciphertext, implicit rejection returns an alternative shared secret. The exhibit compares it with Bob’s original secret and reports the result. The speed comparison is measured live in your browser. It is an educational tool: keys are ephemeral and in-memory — not a key-management system.

In the encapsulation exhibit, Bob’s secret belongs to the ciphertext he sent. Editing that ciphertext clears Alice’s previous result. Decapsulate the current bytes to compare the secrets again. Restoring the original ciphertext lets Alice recover the original shared secret.


The added **MAMBA-Frost** panel set compares sampled Frodo errors with public dithered quantization, follows a small matrix PKE calculation, and measures E8 decoding against coordinate rounding at the same message rate. Those panels are a **faithful toy model of a 2026 preprint — not conformance-tested**. The default source is ePrint 2026/2136, preserved PDF snapshot 2026-09-24 from Open Cryptology (ePrint submitted 2026-09-21). The separately identified NGCC submission specification has a 2026-06-30 cover date and different parameters. The toy code is an independent mathematical implementation, not the submitted reference code.

A separate **conformance panel** evaluates the NGCC submission’s own code (document B only). A TypeScript port of the submitted reference code reproduces all **100 official KAT records** (ten instances, the official SM3-pseudoXOF test build) and **200 deployment-build records** produced by the authors’ Native code with real SHAKE (ten instances, matrix A from AES-128 and from SHAKE128). The authors’ signed statements allow any interested party to “freely use such implementations for evaluation purpose”; that is the use made here, and no open-source licence is claimed. The ePrint parameters have no published code or vectors, so no ePrint KATs are claimed.

## Exhibits

1. **LWE Problem:** small modular equations, sampled errors and the difference between a clean and inconsistent system.
2. **Key Generation:** the real eFrodoKEM WASM keypair and published size accounting.
3. **Encap / Decap:** real shared-secret agreement, modified ciphertexts and implicit rejection.
4. **Frodo vs ML-KEM:** browser operations timed in batches of at least 50 ms, with the timer's resolution shown, and a hybrid derivation. The key-generation ratio is printed to two significant figures, and only when every batch spans at least 20 timer steps.
5. **Error Distribution:** retain Frodo’s 1,000-word table sampler, with Frost’s exact public-dither histogram beside it. Remove dither to see the input-dependent error. The separate q=17 failure chart remains a Frodo teaching toy.
6. **MAMBA-Frost:** small PKE round trip, two-coset integer E8 decoding, a byte-for-byte conformance check of the submitted kem-20 code, author-reported sizes, document differences and all live NGCC findings checked 2026-12-14.
7. **PQ Landscape:** compare the existing post-quantum families and deployment tradeoffs.
8. **Research & Standards:** research directions and standards context. It keeps research focus (for example Scloud+, an unstructured-LWE design from researchers in China) apart from what standards bodies have actually selected.

The visible **Further reading** section sits after the exhibits, outside the main landmark and before the footer. It and the list at the end of this README are generated from `src/reading.json` (`npm run reading:write`).

## When to Use It

- **Long-term archive secrecy with maximum conservatism** — FrodoKEM avoids algebraic structure that could be vulnerable to future attacks, making it suitable when the threat horizon exceeds 20 years.
- **Hybrid KEM deployments** — Combine FrodoKEM with ML-KEM so that security holds if either assumption survives. That property needs a properly designed combiner bound to the ciphertexts and context; the demo's hybrid walkthrough uses a bare concatenation hash for clarity and does not establish it.
- **Understanding LWE fundamentals** — The toy LWE exhibit (n=3, q=97) lets you explore modular arithmetic, noise injection, and Gaussian elimination interactively.
- **Comparing post-quantum KEM trade-offs** — Side-by-side size, speed, and security comparisons between FrodoKEM and ML-KEM with real specification data.
- **Do not use when bandwidth or key size is constrained** — FrodoKEM-976 public keys are ~15 KB versus ~1.2 KB for ML-KEM-768. For TLS or constrained devices, ML-KEM is the standard choice.
- Do NOT treat this as a key-management system — keys are ephemeral and in-memory; it is a teaching demo, not production key storage.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-frodo-vault](https://systemslibrarian.github.io/crypto-lab-frodo-vault/)**

Eight interactive exhibits, including the new MAMBA-Frost panel set: toy LWE problem with adjustable noise and animated matrix multiplication, real FrodoKEM key generation with a parameter size calculator, real encapsulation/decapsulation with a working tamper-rejection test, FrodoKEM vs ML-KEM comparison with a live in-browser benchmark and a real hybrid KEM derivation, error distribution sampling with failure probability visualization, post-quantum KEM landscape overview, and sourced research directions and standards context for structured and unstructured lattices. On a phone the exhibits sit in a numbered two-column grid with Previous / Next buttons and the current exhibit's title.

The live engine uses the few-ciphertext eFrodoKEM-AES variants. At dimensions 640, 976 and 1344 their ciphertexts are 9,720, 15,744 and 21,632 bytes. The reusable salted variants produce 9,752, 15,792 and 21,696 bytes.

The histogram draws one random 16-bit word per error and applies the distribution table for the selected parameter set. Across all 65,536 possible words, each signed bin has the mass in Table A.3. [FrodoKEM specification, §7.5 and Annex A](https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf)

The q=17 toy failure chart exhaustively counts both equally likely message bits and every equally likely integer error in the selected range. It shows exact finite probabilities, with nearest-message decoding on the circle and ties resolved to 0. It does not estimate real FrodoKEM failure rates. Unit and browser tests check independently enumerated outcome counts and the displayed percentages.

Each exhibit is built as a lesson, not just a panel: a stated learning goal up top, predict-before-you-run checkpoints with immediate feedback, a "you should now understand" recall summary at the bottom, a toy-LWE→real-FrodoKEM bridge, a stateful KEM data-flow diagram, a glossary, a common-misconceptions section, evidence-category labels (published spec / standards decision / public statement / interpretation / unknown) on the research-and-standards exhibit, and a closing synthesis question (ML-KEM, FrodoKEM or a hybrid, given a bandwidth budget and a long-term secrecy need) with a model answer behind a disclosure.

## What Can Go Wrong

- **CCA security depends on the FO transform** — raw LWE encryption is only CPA-secure; FrodoKEM's implicit rejection (returning a pseudorandom shared secret on a bad ciphertext) is what blocks chosen-ciphertext, decryption-failure, and plaintext-checking oracle attacks. Skip it and those oracles reopen.
- **Decryption failures are inherent** — LWE KEMs have a small nonzero chance both sides derive different secrets; parameters are tuned to make this negligible, and the FO transform must handle it correctly.
- **Non-constant-time decapsulation** — secret-dependent timing in error sampling or decoding leaks the key, the same class of bug as the timing/cache demos in this suite.
- **Weak Gaussian sampling or RNG** — the error distribution must be sampled correctly from strong randomness; biased noise weakens the underlying LWE hardness.
- **Shrinking keys for bandwidth** — FrodoKEM's large keys tempt parameter shortcuts; dropping below spec trades away the conservative margin that is the entire reason to choose Frodo over ML-KEM.

## Real-World Usage

- **Conservative, long-horizon PQC** — FrodoKEM was published as an ISO/IEC standard in June 2026 (ISO/IEC 18033-2:2006/Amd 2:2026) and is chosen for high-assurance and government contexts where structured-lattice risk is unacceptable. NIST did not select it: it was a Round 3 alternate and was not advanced to Round 4.
- **Hybrid key exchange** — paired with ML-KEM or ECDH through a properly designed combiner, so a session stays secure as long as either assumption holds.
- **Open Quantum Safe / liboqs** — FrodoKEM ships in liboqs and the OQS OpenSSL provider — the same library this demo runs as WebAssembly.
- **Archival confidentiality** — protecting data whose secrecy must outlast any plausible quantum timeline (harvest-now, decrypt-later).

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-frodo-vault
cd crypto-lab-frodo-vault
npm install
npm run dev
```

## MAMBA-Frost: scope and source boundaries

The error panel enumerates every public dither residue for a fixed input and calculates its moments live. With nearest-integer ties upward, the support is `{−Δ/2+1,…,Δ/2}` and the mean is **½**. The variance is `(Δ²−1)/12`, not the second moment. ePrint pk/U have Δ=64 and variance 341.25; its V has Δ=256 and variance 5461.25. NGCC pk/U have Δ=32 and variance 85.25; its V has Δ=1024 and variance 87381.25. Removing dither deliberately invalidates the uniform-error theorem.

The PKE uses n=m=4, ℓ=8, q=65536, centered-binomial η=3 and the ePrint’s compression widths. The first 16-bit message block is editable; the remaining seven are zero. Its displayed calculation is:

```text
B = Q(AS + Dpk) / Δpk
Bhat = Δpk B − Dpk
U = Q(AᵀR + Du) / Δu
V = Q(BhatᵀR + Encode(M) + Dv) / Δv
Uhat = Δu U − Du; Vhat = Δv V − Dv
W = Vhat − SᵀUhat
Etotal = EpkᵀR − SᵀEu + Ev
```

All compression is coordinatewise nearest-grid quantization, all reconstruction is modulo q, and all matrix operations are actually computed. Public seeds generate A/dithers; separate private seeds sample S/R. The seed expander is explicitly **SHA-256 counter expansion**, not the paper’s AES-128 matrix expansion or SHAKE128. Required expansion failures throw during keygen, encryption and decryption. The toy key hashes the message and toy transcript; this does **not** implement the real KEM’s Fujisaki–Okamoto transform or implicit rejection.

The fail-closed monitor is a teaching instrument: it knows the sent message and full trace, checks quantization intervals, cancellation, the E8 root-facet margin and message recovery. A real PKE decryptor does not know these values. Nearest-point decoding alone can return a wrong valid codeword. The visible success fixture deliberately exposes S and states that this toy does not provide confidentiality.

The E8 panel uses fine lattice αE8, coarse qℤ⁸, an integer two-coset nearest-point decoder and a 16-bit block label. Its scalar comparator has the same α, rate and integer noise vector. The approximately 3 dB nominal coding gain is a geometric statement, separate from finite measured success counts. Bounded coordinatewise display noise can favor scalar rounding; the panel states why its observed counts need not rank E8 first. Reproducible experiment noise is not a cryptographic RNG or a Frost DFR estimator.

All comparison sizes are the **ePrint authors’ reported figures**. Its FrodoKEM-640 row uses the reusable 9752-byte ciphertext, while the existing eFrodoKEM-640 engine uses 9720 bytes. Its SCloud+-128 reduction is cited only as the authors’ approximately 8% figure. No browser-to-paper speed claim is made.

The conformance panel runs `src/frost/conformance/kem20.ts`, a port of the submitted code from `MAMBA-Frost.zip` (SHA-256 `ae363dbefd69d64e99987b64105d60bfa376d97c8b58b055665761559c44c78b`): `kem.c`, `frost_macrify_reference.c`, `util.c`, `noise.c` and `frost_e8.h`, plus the NGCC harness's SM3 Hash_DRBG and KDF-SM3 `pseudoXOF`, the Native tree's NIST AES-256 CTR DRBG, AES-128 for matrix A, and FIPS 202 SHAKE. It follows the code where the code departs from the specification: a random salt fed into G, ss = XOF(ct ‖ k), column-major S, R and U (kem-20-4), R sampled with η_s, and column placement of E8 blocks in CC-384 and CC-512. It runs in a Web Worker and compares each record with `kem20-reference.json`: seed and shared secret in full, and SHA-256 of pk, sk and ct. Official answers come from the archive's `API_PKC/Test_Vectors`, which are not republished. Deployment answers come from the archive's Native implementation, built with `OPT_LEVEL=REFERENCE FROST_USE_E8_CODE=1` and `MATRIX_A_BACKEND=AES128` or `SHAKE128`, driven by its `tests/rng.c` seeded with bytes 0…47; they are evaluation fixtures, not official vectors. A match shows the port computes the same bytes as the authors' code, not that the code or scheme is secure. The vectors exercise only successful runs, and JavaScript gives no constant-time guarantee.

The honesty panel includes **kem-20-1 through kem-20-7**, each with severity, status, date, credit and source link. Finding kem-20-3 is Medium after its 2026-11-23 reclassification; findings kem-20-6 and kem-20-7 were added on 2026-12-06 and 2026-12-07. The implementation bugs are not demonstrated breaks of LWQ. Independent implementation, parameter and theoretical analysis now exists; neither the authors’ estimates nor this lab establishes independent validation of the concrete security claims.

## Build & Verify

```bash
npm ci
npm test
npm run reading:check
npm run build
npx playwright install chromium
npm run test:a11y
# Commit real source work before replaying source mutations (§4.1c).
npm run test:frost-mutations
```

The source review and numerical provenance are recorded in [docs/accuracy-findings.md](docs/accuracy-findings.md). The current unit suite has **137 tests**, including **33 Frost source/math tests**, **10 kem-20 conformance tests**, **24 deep-link tests** and **13 batch-timing tests** (a fake coarse clock checks the timer-resolution probe, the batch sizes, the eFrodoKEM per-key cap and the rule that hides the ratio when batches are too short for the timer). The inherited real eFrodoKEM tests remain in place. The Frost source/math tests contain PDF-transcribed constants and hand-derived miniature witnesses, not production KATs. The conformance tests check SM3, SHAKE and AES against their standard vectors, then all ten official Frost-128 and Frost-192 records and the Frost-128 deployment records for both matrix-A backends. In particular, `test_fail_closed_on_excess_noise` owns both omitted-dither compensation and a coarser V quantizer; `wrong_delta` belongs only to the parameter-derivation test.

The browser gate passed **73 tests**, including **16 WCAG scenarios** across all eight tabs at desktop and phone widths, and phone-navigation tests at 320, 380 and 390 px that walk every exhibit with Next and Previous and check for sideways scrolling with each exhibit's disclosures closed and open; the MAMBA-Frost scenarios include a completed conformance check. Six deep-link tests load `#frost`, `#errors`, `#frost-error-panel` and `#frost-conformance` fresh, step Back/Forward between tabs, and follow Exhibit 5's round-trip link, each checking that the target lands just below the sticky bar. It drives actual controls and disclosures, checks identity before scanning, examines axe incompletes, measures text and control contrast, and rejects any accessibility exception baseline. A local browser can be selected explicitly with `PLAYWRIGHT_CHROMIUM_EXECUTABLE=/absolute/path/to/chromium`; CI installs its own matching Playwright browser. The build's two publish-request tests also pass.

The source mutation runner caught **14 of 14 concrete source mutations**: the original 11, plus three owned by the kem-20 conformance tests (AES key length for matrix A, BYTES_SEED_SE, and the SHAKE padding byte). The committed evidence file below records the earlier 11-mutation run; CI deletes and regenerates it on every run. It applies one patch at a time, requires its owning tests to pass before mutation, verifies successful compilation and a changed JavaScript/CSS bundle hash, requires each named test to fail, and restores the exact original source and bundle. It generates [docs/frost-mutation-evidence.json](docs/frost-mutation-evidence.json); a compile failure, missing test, stale test report or unreachable browser never counts as a kill. CI runs the unit, build, browser and mutation gates before Pages deployment. Dependabot grouping, gated auto-merge, pull-request checks and workflow dispatch are retained.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **MAMBA-Frost ePrint (default).** Shanxiang Lyu, Ke Ma, and Junzuo Lai. MAMBA-Frost: A Lattice KEM from Learning With Quantization. IACR Cryptology ePrint Archive, Report 2026/2136, preprint submitted September 21, 2026; Open Cryptology preserved PDF version September 24, 2026, PDF pp. 1–18. No printed revision number or date. No DOI. [https://eprint.iacr.org/2026/2136](https://eprint.iacr.org/2026/2136). Error panel in MAMBA-Frost: Proposition 1 fixes the quantization-error endpoints and nonzero mean; Theorem 1 explains public dithering. Toy PKE: Section 4 reconstructs each quantized matrix by subtracting its dither and derives the total decryption error. E8 decoding: §4.2 (Eqs. 18–20) supplies the quotient code and two-coset decoder, Appendix B.5 its integer constant-time form, and Appendix A the bit-to-codeword label map. Frost-128 sizes: Table 2 owns the default Frost-128 profile; Tables 1 and 3 own all displayed comparison sizes.
- **MAMBA-Frost NGCC submission (different parameters).** Shanxiang Lyu, Ke Ma, Junzuo Lai, Zheng Qin, and Ming Li. MAMBA-Frost: Specification for a Key Encapsulation Mechanism from Learning with Quantization. NGCC/NICCS Round-1 KEM submission, candidate kem-20, June 30, 2026, 33 PDF pages; no numbered revision. No DOI. [https://github.com/ngcc-dev/ngcc-harness/blob/dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/kem-20/kem-20-spec.pdf](https://github.com/ngcc-dev/ngcc-harness/blob/dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/kem-20/kem-20-spec.pdf). Error panel in MAMBA-Frost: Table 3 gives delta_pk = delta_u = 32, but delta_v = 1024; section 6.2 retains the mean of one half. What this preprint and this toy establish: Sections 3 and 4 distinguish five default profiles, compact-ciphertext variants, and ten submitted KAT instances.
- **FrodoKEM error sampler and variants.** FrodoKEM project. FrodoKEM: Learning With Errors Key Encapsulation. Preliminary Standardization Proposal, revision September 29, 2025 (original March 14, 2023), §7.5, §9.6 and Annex A. No DOI. [https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf](https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf). Error Distribution: Section 7.5 and Table A.4 supply the existing sampled-error histogram’s threshold tables. Frost-128 sizes: Section 9.6 and Annex A distinguish standard FrodoKEM from the ephemeral variant used by the live demo.
- **Original Frodo paper (existing reference).** Joppe Bos, Craig Costello, Leo Ducas, Ilya Mironov, Michael Naehrig, Valeria Nikolaenko, Ananth Raghunathan, and Douglas Stebila. Frodo: Take off the Ring! Practical, Quantum-Secure Key Exchange from LWE. Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 1006–1018. [doi:10.1145/2976749.2978425](https://doi.org/10.1145/2976749.2978425). LWE Problem: The original unstructured-LWE construction supplies the background for comparing sampled errors with quantization errors.
- **FrodoKEM construction paper.** Lewis Glabush, Patrick Longa, Michael Naehrig, Chris Peikert, Douglas Stebila, and Fernando Virdia. FrodoKEM: A CCA-Secure Learning With Errors Key Encapsulation Mechanism. IACR Communications in Cryptology, vol. 2, no. 3, 2025. [doi:10.62056/ayivom2hd](https://doi.org/10.62056/ayivom2hd). Encap / Decap: Describes FrodoKEM, a conservative KEM on unstructured lattices that gets IND-CCA security from a variant of the Fujisaki–Okamoto transform applied to FrodoPKE (the step behind the tamper test’s implicit rejection) and multi-target security from a salted form of that transform.
- **Key mismatch attack on Frodo.** Jan Vacek and Jan Václavek. Key Mismatch Attack on ThreeBears, Frodo and Round5. Information Security and Cryptology – ICISC 2020, Springer, 2021, pp. 182–198. [doi:10.1007/978-3-030-68890-5_10](https://doi.org/10.1007/978-3-030-68890-5_10). Encap / Decap: A key mismatch attack whose targets include Frodo; read it as the kind of chosen-ciphertext attack that the Fujisaki–Okamoto check and implicit rejection in the tamper test are there to block.
- **Decryption-failure attacks on CCA-secure lattice schemes.** Jan-Pieter D’Anvers, Qian Guo, Thomas Johansson, Alexander Nilsson, Frederik Vercauteren, and Ingrid Verbauwhede. Decryption Failure Attacks on IND-CCA Secure Lattice-Based Schemes. Public-Key Cryptography – PKC 2019, Springer, 2019, pp. 565–598. [doi:10.1007/978-3-030-17259-6_19](https://doi.org/10.1007/978-3-030-17259-6_19). Error Distribution: Decryption failures can be used to attack lattice schemes even when they are IND-CCA secure; this is the attack class that FrodoKEM’s failure rates, set below each security level in this exhibit, are chosen to rule out.
- **Key-recovery timing attack on FrodoKEM.** Qian Guo, Thomas Johansson, and Alexander Nilsson. A Key-Recovery Timing Attack on Post-quantum Primitives Using the Fujisaki-Okamoto Transformation and Its Application on FrodoKEM. Advances in Cryptology – CRYPTO 2020, Springer, 2020, pp. 359–386. [doi:10.1007/978-3-030-56880-1_13](https://doi.org/10.1007/978-3-030-56880-1_13). Encap / Decap: A key-recovery timing attack on schemes that use the Fujisaki–Okamoto transform, applied to FrodoKEM; it concerns the decapsulation whose re-encapsulation check the tamper test exercises, and this browser demo makes no constant-time claim.
- **Scloud+ and BW32 message coding.** Anyu Wang, Zhongxiang Zheng, Chunhuan Zhao, Zhiyuan Qiu, Guang Zeng, Ye Yuan, Changchun Mu, and Xiaoyun Wang. Scloud+: An Efficient LWE-Based KEM Without Ring/Module Structure. Security Standardisation Research (SSR 2024), LNCS 15559, Springer, 2025, pp. 147–174. Published online April 10, 2025. [doi:10.1007/978-3-031-87541-0_7](https://doi.org/10.1007/978-3-031-87541-0_7). E8 decoding: The authors use BW32 lattice coding for noise control; compare that idea with the E8 block shown here. Frost-128 sizes: This is the Scloud+ design reference. The comparison sizes and approximately 8% claim belong exclusively to the Frost ePrint tables and abstract.
- **Independent implementation findings.** Contributors credited individually in the findings; site maintained by Markku-Juhani O. Saarinen. MAMBA-Frost (kem-20): implementation and side-channel findings. ngcc.dev, findings kem-20-1 through kem-20-7, live page checked December 14, 2026. No DOI. [https://ngcc.dev/reports/kem-20.html](https://ngcc.dev/reports/kem-20.html). What this preprint and this toy establish: Read each finding’s scope, status, date and limits; implementation faults are distinct from a break of the hardness assumption. Toy PKE: Findings kem-20-1 and kem-20-3 motivate throwing on failed dependencies in the toy model.
- **Independent compiled-code review.** ngcc.dev contributors. Constant-time review: MAMBA-Frost. ngcc.dev, compiled-code update December 6, 2026; live page checked December 14, 2026. No DOI. [https://ngcc.dev/constant-time/kem-20.html](https://ngcc.dev/constant-time/kem-20.html). What this preprint and this toy establish: The E8 selection can acquire branches after compilation; JavaScript correctness is not a constant-time claim.
- **Sibling candidate MAMBA-NIKE: static-key recovery.** Zhenyu Xiong and Mingsheng Wang. Cryptanalysis of the ICCS NGCC Round-1 Public-Key Candidates. IACR Cryptology ePrint Archive, Report 2026/2232, preprint received September 27, 2026; last revised October 1, 2026; §6. No DOI. [https://eprint.iacr.org/2026/2232](https://eprint.iacr.org/2026/2232). What this preprint and this toy establish: Section 6 shows a key-reuse reaction attack on the Ring-LWQ sibling MAMBA-NIKE: its passive theorem stands, and the stated remedy is a chosen-ciphertext transform, which Frost’s KEM already applies.
- **NGCC Round 1 independent report.** Markku-Juhani O. Saarinen and Jintai Ding. NGCC Round 1: Independent Report on The First Two Months of public evaluation in the Next Generation Commercial Cryptographic (NGCC) algorithms program. IACR Cryptology ePrint Archive, Report 2026/3132, preprint received November 30, 2026; last revised December 4, 2026. No DOI. [https://eprint.iacr.org/2026/3132](https://eprint.iacr.org/2026/3132). What this preprint and this toy establish: The round-wide report collects findings from 21 September to 20 November 2026 and separates design findings from implementation errors.
- **Independent LWQ research and its limits.** Ziwei Hong and Zhongqiu Fang. Learning with Quantization and Worst Case Lattice Problems. IACR Cryptology ePrint Archive, Report 2026/2613, preprint submitted October 23, 2026; Open Cryptology preserved version November 11, 2026; abstract and stated reduction scope. No DOI. [https://eprint.iacr.org/2026/2613](https://eprint.iacr.org/2026/2613). What this preprint and this toy establish: Independent LWQ work exists, but its stated scope does not validate hardness at the concrete MAMBA parameters.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [LWE Hints](https://systemslibrarian.github.io/crypto-lab-lwe-hints/)
- [Scloud+ Vault](https://systemslibrarian.github.io/crypto-lab-scloud-vault/)
- [Hybrid Guide](https://systemslibrarian.github.io/crypto-lab-hybrid-guide/)
- [BIKE Vault](https://systemslibrarian.github.io/crypto-lab-bike-vault/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
