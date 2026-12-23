# MAMBA-Frost panels — source and accuracy review

Review date: **2026-12-12**. Baseline: `origin/main`, commit
`b75eda685b6196b770d06df8646788d0d0e21eb4`.

The binding specification is the Crypto Lab
[`audits/_MASTER-TEMPLATE.md`](https://github.com/systemslibrarian/crypto-lab/blob/main/audits/_MASTER-TEMPLATE.md),
read before implementation, especially source ownership (§2.2), independent claims
(§4.1b), source mutations (§4.1c), and honest limitations (§4.1d).
This task adds panels to an existing lab; existing FrodoKEM operations, references,
sampler tables, and parameter vectors remain their own evidence track.

## 1. VERIFY FIRST: current lab and scope

### Existing error-distribution panel

At the baseline, `src/main.ts`'s `panel-errors` includes:

- A button generating **1,000** errors for the currently selected Frodo parameter
  set and a histogram of the actual integer outputs.
- `sampleErrorWord` in `src/math.ts`, which uses the low bit of an unsigned
  **16-bit** word for the sign and the remaining **15 bits** for magnitude,
  comparing them with the published cumulative thresholds.
- The existing source is FrodoKEM's
  [2025-09-29 proposal, §7.5 and Table A.4](https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf).
- A separate scalar failure experiment and an exact finite failure-probability
  chart at **q = 17**. These already say that they do not estimate full FrodoKEM
  failure probability.

**Disposition:** retain this sampler and its histogram. The Frost error panel is
placed beside it and computes error from a public dither and quantization of the
linear input. The new round-trip panel supplies the matrix reconstruction and
error identity that the scalar q=17 example does not show.

### Public source, license, and KAT review

Public submission code **does exist**, and a public KAT generator **does exist**.
The [Tongsuo community mirror](https://github.com/Tongsuo-Project/NGCC-candidates/tree/main/kem-20/Implementations)
identifies its source as the official Round-1 package, checked on 2026-10-20.
Its stated original archive SHA-256 is
`ae363dbefd69d64e99987b64105d60bfa376d97c8b58b055665761559c44c78b`.
The mirror says it preserves submitter sources unchanged; that is provenance,
not a general reuse license.

The complete recursive mirrored implementation tree contained 542 entries and
was not truncated. It had no LICENSE, COPYING, or NOTICE file and no `.rsp`,
`.req`, or `.txt` answer fixtures. The core
[`kem.c`](https://github.com/Tongsuo-Project/NGCC-candidates/blob/main/kem-20/Implementations/Reference_Implementation/MAMBA-Frost-128/Frost/src/kem.c)
header does not contain a license grant.
[`KAT_KEM.c`](https://github.com/Tongsuo-Project/NGCC-candidates/blob/main/kem-20/Implementations/Reference_Implementation/MAMBA-Frost-128/KAT_KEM.c)
contains ICCS program-purpose/disclaimer wording rather than a verified general
reuse license. The optimized Frost-128 README documents KAT generation and
reproduction commands.

Crucially, the **NGCC PDF §4 and Table 5 explicitly describe submitted KATs** under
`API_PKC/Test_Vectors/`, including `KAT_KEM_MAMBA-Frost-128.txt`. That directory is
absent from the inspected mirror. The official ZIP and candidate-directory
downloads returned HTTP 405 in this environment. The exact organizer archive
link is [MAMBA-Frost.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/MAMBA-Frost.zip).
The review therefore does not
assert that no KATs exist or that the original archive has no license. It found
no usable Frost reuse license and verified no ePrint-compatible expected-answer
fixture. An NGCC fixture would in any case use the different NGCC parameters.

**Disposition (2026-12-12, superseded for document B on 2026-12-14; see §9):**
original TypeScript teaching mathematics, no ported reference implementation and
no conformance/KAT claim. The toy panels keep this scope:

> faithful toy model of a 2026 preprint — not conformance-tested

The fail-closed dependency checks are teaching controls, not a reproduction of
the complete KEM or its Fujisaki–Okamoto implicit rejection.

## 2. The two PDFs: identities and separate ownership

Both PDF files were opened and their relevant text and tables read before
implementation. The stable parameter-owner IDs below are used in
`src/frost/sources.ts` and the test names.

| Field | Default ePrint document | NGCC document |
|---|---|---|
| Owner ID | `eprint-2026-2136-20260924` | `ngcc-kem20-20260630` |
| Title | MAMBA-Frost: A Lattice KEM from Learning With Quantization | MAMBA-Frost: Specification for a Key Encapsulation Mechanism from Learning with Quantization |
| Authors | Shanxiang Lyu; Ke Ma; Junzuo Lai | Shanxiang Lyu; Ke Ma; Junzuo Lai; Zheng Qin; Ming Li |
| Version/date | Open Cryptology preserved PDF version 2026-09-24; ePrint submitted 2026-09-21; no printed revision number or date | Cover date June 30, 2026; no numbered revision |
| Length | 18 PDF pages | 33 PDF pages |
| DOI | None: ePrint preprint | None: submission specification |
| SHA-256 | `a68820ff578b0d688387ff9909d94e75fc2d72b7224d22e3ee6ec5135be55892` | `2dec9ef65180e7fbbaa90315124fe8dc055dffa34b86e45c33c2782bbd7ca020` |

Primary/canonical and pinned retrieval links:

- ePrint [canonical record](https://eprint.iacr.org/2026/2136) and
  [exact mirror version](https://opencryptology.org/2026/2136/versions/20260924T034601Z.pdf).
  The 2026-09-24 date identifies the **Open Cryptology preserved PDF snapshot**,
  not a verified new ePrint revision on that day. The PDF has no printed date or
  numbered revision. Its creation metadata and the ePrint submission record say
  2026-09-21; those are recorded separately from the snapshot date.
- NGCC [pinned specification](https://github.com/ngcc-dev/ngcc-harness/blob/dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/kem-20/kem-20-spec.pdf)
  and [matching pinned PDF download](https://cdn.jsdelivr.net/gh/ngcc-dev/ngcc-harness@dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/kem-20/kem-20-spec.pdf),
  selected through the live ngcc.dev report's specification link.

### Frost-128 values checked independently

| Quantity | ePrint Table 2, PDF p.13 | NGCC Table 3, printed p.9 / PDF p.10 |
|---|---:|---:|
| n = m | 576 | 512 |
| Message dimensions | ℓ = 8 | (ℓr, ℓs) = (8, 8) |
| q | 65,536 = 2^16 | 32,768 = 2^15 |
| b_msg | 2 | 2 |
| (ηs, ηr), centered binomial | (3, 3) | (2, 2) |
| (t_pk, t_u, t_v) | (10, 10, 8) | (10, 10, 5) |
| (Δ_pk, Δ_u, Δ_v), from q/2^t | (64, 64, 256) | (32, 32, 1,024) |
| Public key, bytes | 5,792 | 5,152 |
| Ciphertext, bytes | 5,856 | 5,192 |
| Secret key, bytes | 7,584 | 6,736 |
| Core-SVP classical, bits | 128.56 | 107.75 |
| Core-SVP quantum, bits | 116.93 | 98.58 |
| log2 whole-ciphertext failure bound | −143.45 | −169.44 |

The NGCC table additionally reports MATZOV **131.85** and a **16-byte** shared
secret. These are not substituted for the ePrint Core-SVP figures. A profile's
name is not a promise that every cost model yields that many bits of security.

### Uniform error and the Δ = 32 question

The ePrint Proposition 1 (PDF p.5) and NGCC §6.2 (printed p.15 / PDF p.16) use
the same tie-upward quantizer and finite interval:

`e = Q(x + d) − (x + d) ∈ {−Δ/2 + 1, …, Δ/2}`.

The mean is **1/2**, variance is **(Δ²−1)/12**, and second moment is
**(Δ²+2)/12**. The second moment matters in product-error calculations and must
not be silently replaced with centered variance.

| Owner | Component | Δ | Inclusive interval | Mean | Variance | Second moment |
|---|---|---:|---|---:|---:|---:|
| ePrint | pk, U | 64 | −31 through 32 | 0.5 | 341.25 | 341.5 |
| ePrint | V | 256 | −127 through 128 | 0.5 | 5,461.25 | 5,461.5 |
| NGCC | pk, U | 32 | −15 through 16 | 0.5 | 85.25 | 85.5 |
| NGCC | V | 1,024 | −511 through 512 | 0.5 | 87,381.25 | 87,381.5 |

**Answer:** yes, **85.25 applies to the NGCC public-key and U errors**. It does
not apply to that document's V error. None of these quantization errors has mean
zero. Uniformity is the marginal distribution over fresh independent uniform
dither for a fixed input; public dither does not mean secret randomness has
vanished from the secret matrices S and R.

### Ten NGCC instances: precise distinction

Table 3 lists five default profiles, Frost-128 through Frost-512. Table 4 adds
the two numerically distinct compact-ciphertext layouts at 384 and 512.
Table 5 lists ten implementation/KAT instances because CC-128, CC-192 and CC-256
also have instance directories while sharing their default counterparts'
external sizes. Do not describe ten independently different parameter tuples.

## 3. Size comparison and retained Frodo behavior

All three comparison rows are owned by **the ePrint**, Tables 1 and 3 (PDF pp.2
and 14). They are labeled as the authors' reported figures.

| Compared profile | pk, bytes | ct, bytes | pk + ct, bytes |
|---|---:|---:|---:|
| Frost-128 | 5,792 | 5,856 | 11,648 |
| FrodoKEM-640 | 9,616 | 9,752 | 19,368 |
| SCloud+-128 | 7,200 | 5,456 | 12,656 |

The approximate **40%** and **8%** claims come from the ePrint abstract/§6.2.
The SCloud+-128 comparison is attributed only to that source. No SSH draft is a
size source. No speed result from this toy is presented as an implementation
benchmark.

The existing WASM demo and `src/math.ts` use **eFrodoKEM-640-AES**, whose
ciphertext has **9,720 bytes**. The ePrint's comparison row is the standard
FrodoKEM format with **9,752 bytes**. The **32-byte** difference corresponds to
the salt omitted by the ephemeral format; see FrodoKEM proposal §9.6 and Annex A.
These are different formats, so the existing implementation and its vectors
must not be edited to match a historical comparison row. The new size panel
states the distinction.

## 4. Live findings and candidacy

The [NGCC implementation report](https://ngcc.dev/reports/kem-20.html) and
[constant-time review](https://ngcc.dev/constant-time/kem-20.html) were fetched
directly on 2026-12-12. The latter's search-index copy was stale; the direct live
page includes the 2026-12-06 compiled E8 check. Exact finding descriptions,
credits and per-finding links are rendered from `FROST_FINDINGS`.

| Finding | Severity | Status | Finding date |
|---|---|---|---|
| kem-20-1 | High | Confirmed | 2026-10-04 |
| kem-20-2 | Low | Confirmed | 2026-11-15 |
| kem-20-3 | Medium | Confirmed | 2026-11-16 |
| kem-20-4 | Low | Confirmed | 2026-12-05 |
| kem-20-5 | Low | Confirmed | 2026-12-06 |
| kem-20-6 | Low | Confirmed | 2026-12-06 |
| kem-20-7 | Low | Confirmed | 2026-12-07 |

Live report SHA-256:
`93293303cea6ced73d3ea6048ccb89e1f2ea9526cf9defd02f8a091051f57d5a`.
Live constant-time page SHA-256:
`4607d468067646e1ab51f76872be84a671f3af46382d37f8a351b70c4d0c1fc2`.

**New since finding -5:** -6 concerns optimized GCC/LTO key mismatch; -7
concerns concurrent reference AES state. All findings are implementation or
side-channel findings, not breaks of the LWQ assumption. Their scope and
experimental limits belong with the findings, especially the absence of a
demonstrated remote fault trigger or measured timing/key-recovery attack.

The [ngcc.dev candidate record](https://ngcc.dev/reports/kem-20.html), linked
official package, and [source provenance](https://github.com/Tongsuo-Project/NGCC-candidates/blob/main/provenance/source-catalog.json)
identify MAMBA-Frost as **kem-20**, a first-round KEM candidate in the Chinese
NGCC/NICCS commercial cryptography call. ngcc.dev is an **independent** analysis
site, not NICCS. The official package-directory fetch failed here, so candidacy
is supported by the linked submission, its specification and the provenance
record, not an invented successful live organizer-page inspection. Candidate
status does not make the proposal a standard.

## 5. Bibliography checks and honest security wording

Crossref Works API checks were performed on 2026-12-12:

- [Scloud+ DOI metadata](https://api.crossref.org/works/10.1007/978-3-031-87541-0_7):
  Anyu Wang, Zhongxiang Zheng, Chunhuan Zhao, Zhiyuan Qiu, Guang Zeng, Ye Yuan,
  Changchun Mu, Xiaoyun Wang, in that order. The publication title is *Scloud+:
  An Efficient LWE-Based KEM Without Ring/Module Structure*. Pages 147–174;
  publication year **2025**, online date **2025-04-10**. The
  [publisher record](https://link.springer.com/chapter/10.1007/978-3-031-87541-0_7)
  confirms the event **SSR 2024** and series **LNCS 15559**. Crossref did not
  supply volume/issue fields; the LNCS volume is publisher-verified. Its abstract
  explicitly describes BW32 lattice coding, supporting the cross-link.
- [Existing Frodo DOI metadata](https://api.crossref.org/works/10.1145/2976749.2978425):
  Joppe Bos, Craig Costello, Leo Ducas, Ilya Mironov, Michael Naehrig, Valeria
  Nikolaenko, Ananth Raghunathan, Douglas Stebila. Crossref title *Frodo* plus
  subtitle *Take off the Ring! Practical, Quantum-Secure Key Exchange from LWE*;
  ACM CCS 2016, pages 1006–1018, published 2016-10-24. This is a retained
  reference; new quantitative Frost comparisons are sourced to the Frost PDF.

Existing Frodo references and the distinct Scloud+ preprint citation are
preserved. The newer Scloud+ proceedings citation is not silently assigned the
preprint title *a Lightweight LWE-based KEM…* or a 2024 publication year.
The visible reading section holds full citations, exact DOI URLs, check dates and
per-exhibit reading notes. Its data was `FROST_SOURCES`; since 2026-12-23 it is
`src/reading.json`, with the DOI records in `docs/doi-verification.json`. The live Master Catalog, its Review Map, Unit Needs and Review Findings
were screened read-only on 2026-12-12. The verified work IDs and saved-edition
qualifications are recorded with that data:

| Source | Catalog ID | Saved-copy reading and edition boundary |
|---|---|---|
| Default Frost ePrint | CL4671 | 18 pages; Proposition 1, Algorithms 1–3, §§4.2–4.3 and Tables 1–3 read. Saved metadata size 609,953 B and catalog-recorded SHA match the local pinned PDF. No new raw Drive-byte hash is claimed. |
| Scloud+ | CL9065 | 29-page manuscript; abstract and §3 BW32 construction read. The catalog links the proceedings DOI; the saved manuscript and 2025 chapter pagination differ. |
| Independent LWQ paper | CL5333 | 35-page saved ePrint; abstract and §1.1 read for scope and limitations, not a full proof audit. |
| Original Frodo | EP2016-0659 | 26-page full version dated 2017-02-23; edition notice, abstract and §3.3 read. The notice names the 2016 proceedings DOI and says Tables 1–4 were updated. The editions are not treated as identical. |
| NGCC specification | Unconfirmed | Exact title/filename and catalog-title searches found no verified matching saved edition; the distinct public 33-page pinned PDF was read. |
| Frodo proposal, 2025-09-29 | Unconfirmed | Exact title/filename and catalog-title searches found no verified matching proposal. Related CL197 is the separate 2025 CiC article, not this proposal. |

The Frodo Vault Review Map block (440 candidate rows, 34255–34694) was screened
as metadata, not scientifically read in full. It includes CL4671 at rank 50,
CL9065 at rank 195 and the current construction article CL197 at rank 4.
CL5333 was added through direct canonical-title search. Unit Needs row 59
identifies original/current Frodo and vector needs; a Frost teaching model
does not fulfill production-vector needs. Prior findings
`CL-FRODO-VAULT-20261128-001` through `-005` and
`CL-SCLOUDVAULT-20261129-001` through `-005` were read for the sampler,
variant, historical-parameter, benchmark, coding and hybrid/FO qualifications.
The current exact sampler and ephemeral variant were retained accordingly.
No prior finding for CL4671 or CL5333 was returned in the exact-ID review search.

The NGCC exact-title search returned related CL4671/CL5333 papers; the filename
search returned no `kem-20-spec.pdf`. The returned Frost ePrint is 609,953 B,
whereas the local NGCC PDF is 1,004,209 B with a different SHA, byline, page count
and parameter table. The NGCC spec has no verified ePrint identifier to search;
2026/2136 belongs to the other document. The proposal search returned related
Frodo papers, including CL197; its title and publication identity differ.
No exact saved proposal candidate was available for a hash comparison. These
bounded checks leave IDs unconfirmed; they do not claim global absence from
Drive and do not block the public-source readings. No catalog records were
changed or duplicate PDFs created.

Provisional catalog routing for CL4671/CL5333 confuses the MAMBA-Frost name with
FROST threshold signatures. This is recorded as a catalog-screening limitation;
the read papers establish that these panels concern lattice quantization.
No catalog routing was changed by this repository task.

“No independent cryptanalysis yet” is too broad. Independent implementation
analysis already exists, as does
[PQC-X's NGCC parameter review](https://sa-ngcc.org/c/mamba-frost). Hong and Fang's
[*Learning with Quantization and Worst Case Lattice Problems*, ePrint 2026/2613](https://opencryptology.org/2026/2613),
submitted 2026-10-23 and preserved by Open Cryptology on 2026-11-11, also studies
MAMBA-motivated LWQ. Its abstract expressly
limits the result: it does not establish a complete worst-case reduction for
the interval-uniform errors or hardness at concrete MAMBA parameters. That
abstract and its scope were read; no claim is made to have independently
verified the proof.

**Disposition:** say no independent break of the LWQ assumption was identified
in this review, while acknowledging independent analysis. Attribute the
displayed Core-SVP estimates and LWQ-to-LWE theorem to the authors. The theorem
is a claimed reduction/correspondence, not a measured guarantee for a product.

## 6. Discrepancy and qualification register

| Item | Evidence | Disposition |
|---|---|---|
| Prompt numerical Frost-128 values | Both PDFs' parameter tables | **No numeric disagreement found** for the supplied values. Keep them separately attributed. |
| “NGCC Δ=32” | NGCC §2.1/Table 3/§6.2 | True only for pk/U; V uses 1,024. The 85.25 example is labeled accordingly. |
| Date/version identity | PDF covers and exact mirror record | Open Cryptology preserved PDF snapshot 2026-09-24, ePrint submission/creation 2026-09-21; no printed ePrint date/revision. NGCC cover 2026-06-30. No new ePrint revision on September 24 is asserted. |
| Ten NGCC sets | NGCC Tables 3–5 | Ten API/KAT instances; CC-128/-192/-256 repeat default external sizes. |
| kem-20-3 severity in prompt | Live report | Use **Medium**, reclassified from High on 2026-11-23; original finding date remains 2026-11-16. |
| Findings newer than -5 | Live report | Include -6 (2026-12-06) and -7 (2026-12-07). Also include the previously omitted -4. |
| “No independent cryptanalysis yet” | Live report, PQC-X and ePrint 2026/2613 | Qualify to absence of an identified independent LWQ break; acknowledge independent work. |
| “No reference code/KATs” fallback | Mirror and NGCC §4 | Code and generators exist; spec describes KATs. Toy panels keep the toy label. Superseded for document B on 2026-12-14: the official archive was obtained, its KATs reproduced, and the authors' evaluation-use grant found (§9). No ePrint-parameter fixture exists. |
| Scloud+ SSR 2024 citation year | Crossref and publisher | Event is 2024; published proceedings chapter is 2025 with its published title. |
| Frodo ciphertext in old panel vs new comparison | Existing eFrodo implementation; ePrint tables; Frodo proposal | Preserve 9,720-byte ephemeral implementation and label authors' 9,752-byte standard comparison. |

## 7. Acceptance evidence ownership

`tests/frost-sources.test.ts` writes literal expectations from one document per
test. It never imports generated expectations from the mathematical engine.
The model's mechanism tests separately check public dithering, nonzero mean,
correct reconstruction, the total-error identity, both E8 cosets, decoding,
and dependency failure. These are teaching-model checks, not Frost KATs.

The required mutations belong to mechanisms: remove dither, disable an E8 coset,
change the W subtraction sign, omit reconstruction's dither subtraction, enlarge
Δ_v, and corrupt parameter derivation. In particular, reducing a delta reduces
quantization error; `wrong_delta` must therefore be caught by the parameter
derivation test, not claimed to violate an upper error bound. Enlarging Δ_v and
omitting dither subtraction are assessed against known-message toy diagnostic
bounds. A nearest-lattice decoder alone can return a wrong valid codeword;
the demo must not claim it detects every large-noise event without that
diagnostic ground truth.

Build, browser claims, axe/WCAG and concrete source-mutation run evidence are
reported by the owning runners. This source audit does not substitute prose for
an executed gate or claim deployment before the published build is checked.

## 8. Executed source-mutation acceptance

The real implementation was committed as
`d12a146de4ea49ced495dba10b90d1fecf42437d` before mutation execution. The runner
generated [frost-mutation-evidence.json](frost-mutation-evidence.json) on
2026-12-12, starting at 14:35:48.479 UTC and completing at 14:38:31.194 UTC.
All **11 concrete source mutations were killed**. Every owning test passed
before its patch, every changed source built successfully, and every restored
JavaScript/CSS bundle returned to SHA-256
`d62a635c37abaaf76c9221cb69f5eaf67987cafef63457193d216cf1ac7cfda0`.
This is the runner's combined sorted asset-name/byte hash, not a PDF hash.
The GitHub implementation file tree
`cfe43ca57d346b04c4734bac1ded5a5f3274d10f` is identical to the implementation
used by the complete 57-test browser run. The mutation evidence was regenerated
against the GitHub commit so its owner is available in the published history.

| Source mutation | Required owning test |
|---|---|
| Remove public dither before quantization | `test_dither_uniformity_eprint` |
| Replace the E8 half-integer coset with the integer coset | `test_e8_half_coset` |
| Add instead of subtract in W | `test_pke_cancellation_sign` |
| Omit reconstruction's dither subtraction | `test_fail_closed_on_excess_noise` |
| Double the V quantization step | `test_fail_closed_on_excess_noise` |
| Halve derived Δ | `test_parameter_derivation_eprint` only |
| Return zero bytes on failed XOF/hash | `test_fail_closed_on_xof_failure_keygen`, `_encaps`, `_decaps` |
| Remove the known-message decode-failure guard | `test_fail_closed_on_decode_failure` |
| Break W inside the successful negative-claim fixture | `test_toy_success_does_not_provide_confidentiality` |
| Remove that fixture's visible confidentiality limitation | `test_toy_success_does_not_provide_confidentiality` |
| Degrade the actual result-text foreground | `WCAG frost: reachable states at 1280px` |

The two excess-noise mutants failed through the actual V-error envelope check:
the independent witness moves from +127 to +256 without subtraction, or to
−129 with Δ_v = 512. The smaller-Δ mutant failed the expected parameter tuple,
not an upper error bound. Disabling the decode-failure guard changes the named
failure cause; the separate margin guard can still reject, so this mutation is
not described as necessarily returning a key. The accessibility mutant failed
on axe's serious `color-contrast` finding at `#frost-pke-result > strong`.

The unit run passed **89/89 tests** (32 new Frost tests), and the build's
publish-request suite passed **2/2 tests**. Source bibliography synchronization
and duplicate-key-rejecting workflow YAML validation also passed. No pinned
Frodo vectors, acceptance thresholds, or accessibility exemptions were changed.
The CI workflow runs the source mutation suite before the Pages artifact can
be deployed, and uploads evidence generated by that CI run.

After all mutations were restored, the final production-build browser run
passed **57/57 tests**, including **16 WCAG scenarios** across all eight tabs
at 1280 px and 380 px. It exercised successful and failed operations, opened
disclosures and computed matrix tables through actual controls, and verified
input retirement and unchanged-input preservation. It reported zero axe
violations, zero unresolved non-contrast incompletes, and zero failures from
the independent text/nontext contrast checks. The exemption baseline is empty.
Local verification used Chromium 158.0.8127.0 via the explicit executable
override; CI installs the browser matching its installed Playwright version.
Desktop and narrow computed-state screenshots were inspected.

Grouped dependency updates, gated Dependabot auto-merge, the pull-request gate
and workflow dispatch are all retained. The implementation and this audit
record are committed directly to `main`; no branch or pull request is used.

## 9. kem-20 conformance check (2026-12-14)

**Archive.** `MAMBA-Frost.zip` was downloaded from the
[NICCS Round 1 candidate list](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/MAMBA-Frost.zip)
on 2026-12-14. SHA-256
`ae363dbefd69d64e99987b64105d60bfa376d97c8b58b055665761559c44c78b` matches
ngcc.dev and the Tongsuo mirror's stated original. `Algorithm specifications/MAMBA_Frost_Doc.pdf`
is byte-identical to the pinned NGCC specification
(`2dec9ef65180e7fbbaa90315124fe8dc055dffa34b86e45c33c2782bbd7ca020`). The archive
contains `API_PKC/Test_Vectors` with ten official KAT files (ten records each);
the CC-128, CC-192 and CC-256 files are byte-identical to the default ones.

**Licence.** The archive's `Intellectual property` folder holds B.1 and B.3
statements signed by each of the five authors. B.3 (implementation owners): “any
interested party, including the program organizer, public reviewers, etc., can
freely use such implementations for evaluation purpose”, with “no restriction on
worldwide disclosure and free adoption” only if the algorithm is selected for
standardization. B.1 grants the same evaluation use and declares no patents. No
open-source licence is attached to the Frost code; `aes_c.c` is the public-domain
tiny-AES, and the harness files carry an ICCS program notice. **Disposition:** the
conformance panel and its port are published as an evaluation under that grant,
quoted on the page. The official vector files are not republished; the page
carries SHA-256 digests of pk, sk and ct, with seed and ss in full.

**Baseline.** The archive's C reference for Frost-128, built with its own
Makefile, reproduces its official KAT file byte for byte (`make kat-generate`,
then `cmp`).

**Port.** `src/frost/conformance/kem20.ts` follows the code: SM3 Hash_DRBG and
KDF-SM3 `pseudoXOF` (ICCS `drng.c`, `auxfunc.c`), AES-128 for matrix A keyed with
seed_A[0..16], MSB-first packing, column-major S, R and U, the fixed-point E8
decoder, BYTES_SEED_SE = 2·CRYPTO_BYTES, a random salt fed into G, and
ss = XOF(ct ‖ k). Results in Node: **100/100** official records across the ten
instances; seed, pk, sk, ct, ss and the decapsulated ss all byte-identical.

**Deployment build.** The archive's `Native_Implementation` has the same KEM core
(only static-assert macros differ) with real FIPS 202 SHAKE, plus NIST-style KAT
generators but no vector files. It was built from the archive with
`OPT_LEVEL=REFERENCE USE_OPENSSL=FALSE FROST_USE_E8_CODE=1` (its Makefile
otherwise defaults to the scalar codec) for `MATRIX_A_BACKEND=AES128` and
`SHAKE128`. A ten-record driver around the authors' library used its
`tests/rng.c` NIST AES-256 CTR DRBG seeded with bytes 0…47, drawing one 48-byte
seed per record. The port matched **200/200** of those records (ten instances ×
two matrix-A backends). These are evaluation fixtures generated here, not
official vectors.

**What it shows.** The port computes the same bytes as the authors' code. It
does not show security. The vectors exercise only successful runs; reproducing
the adapter's fail-open XOF behaviour (kem-20-3) would still match every record.

**Findings re-check.** The [report](https://ngcc.dev/reports/kem-20.html) and
[constant-time review](https://ngcc.dev/constant-time/kem-20.html) were fetched
directly on 2026-12-14 (both `Last-Modified: Mon, 14 Dec 2026 03:44:46 GMT`).
Report SHA-256 `c9e87c6b4a5772f400eb4c7fbcb5564b98411c5e805dc36a59ced8cd2c2ff2df`;
constant-time page SHA-256
`b8b864dfddead3aa806191a29b58893a74dca1a3ec2d0e2a7e607adc3967fd8b`. Findings
kem-20-1 to -7 are unchanged in severity, status and date, with no new findings.


## 10. Accuracy fixes to the MAMBA-Frost tab (2026-12-15)

Checked against the pinned ePrint 2026/2136 PDF (catalog copy CL4671, 18 pages,
609,953 bytes, SHA-256 a68820ff…5892, recomputed and matching the pin) and the
NGCC kem-20 specification (SHA-256 2dec9ef6…a020, verified).

1. **E8 decoder citation.** ePrint Appendix A (p. 16, Eqs. 45–51, Lemma 5) is
   the rectangular-form label map, not the decoder. The two-coset D8 / D8+½
   nearest-point decoder is §4.2 (p. 9, Eq. 20; the quotient code is Eqs. 18–19),
   and its integer constant-time form is Appendix B.5 (p. 17). Corrected in the
   E8 panel source note and in the ePrint `frost-e8` reading entry.
2. **MATZOV row.** NGCC Table 3 (PDF p. 10) and §3.1 give MATZOV as the main
   concrete estimate (131.85 for Frost-128) and Core-SVP as classical/quantum
   baselines (107.75 / 98.58). Showing only Core-SVP made the NGCC column read
   as far below 128 bits. The version table now has a “MATZOV estimate (NGCC
   headline)” row (ePrint: not reported) and a sentence telling readers to
   compare each column with its own target, because the estimator setups differ.
3. **Unpublished ePrint code.** ePrint Table 3 footnote 1 (p. 14) and Table 5
   (p. 18) show the authors ran a paper-parameter implementation. It has not
   been published. https://pqc-mamba.github.io/implementations.html lists the
   GitHub repository for Frost, and for every other MAMBA scheme (Viper,
   Viper+, Copa, Copa+, Phantom), as “TBD”. This was checked on 2026-12-15 from
   a copy of the page the requester pasted into the session, because the
   session cannot reach github.io directly. Wording changed from “No ePrint-parameter code or vectors
   exist” to “No code or vectors for the ePrint parameters have been published”.
4. **Toy expansion note.** ePrint Appendix B.2 (pp. 16–17): matrix A is expanded
   with AES-128 by default (SHAKE128 backend available), and the other XOF calls
   use SHAKE128 at Frost-128. The toy note now says “not the paper’s AES-128
   matrix expansion or SHAKE128”; the same wording was corrected in the README
   and in a `types.ts` comment.
5. **Sibling-candidate context.** MAMBA-NIKE is kex-06 (ngcc.dev) and is built
   from Ring Learning with Quantization (its specification's title and abstract).
   Xiong and Wang, ePrint 2026/2232 (catalog CL6033, §6), recover 30/30
   MAMBA-NIKE-128 and 5/5 MAMBA-NIKE-384 static keys in about 71 non-adaptive
   queries, using the reference code's −DSTATISTICAL_TEST build that exposes the
   raw reconciliation string. They estimate about 2^15 queries through the
   deployed hashed-key API, and ngcc.dev finding kex-06-2 (Critical, Confirmed,
   2026-09-27) reports full recovery through that API from 213–666 session-key
   reveals. The paper states that the passive theorem stands and that the remedy
   is a chosen-ciphertext transform. Frost's KEM applies a Fujisaki–Okamoto
   transform with implicit rejection (ePrint §5; NGCC Algorithm 8). The page
   says this is a key-reuse reaction attack, not a break of LWQ, and keeps the
   test-build qualifier. Added to FROST_SOURCES: ePrint 2026/2232 (CL6033) and
   the NGCC Round 1 independent report, ePrint 2026/3132 (Saarinen and Ding,
   received 2026-11-30, revised 2026-12-04; no catalog ID). 2026/3132 is cited
   as the round-wide report only: its text read here mentions MAMBA-Frost for
   kem-20-2 and does not discuss MAMBA-NIKE.
