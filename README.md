# crypto-lab-frodo-vault

## What It Is

FrodoKEM is a post-quantum Key Encapsulation Mechanism (KEM) built on the plain Learning With Errors (LWE) problem — no ring or module structure. Unlike ML-KEM (FIPS 203), which gains speed from structured polynomial arithmetic, FrodoKEM relies only on the most conservative lattice hardness assumption: unstructured LWE, introduced by Regev (2005). This demo runs the **ephemeral FrodoKEM variant (eFrodoKEM)** — genuine key generation, encapsulation, and decapsulation from [liboqs](https://github.com/open-quantum-safe/liboqs) (the Open Quantum Safe project), compiled to WebAssembly via [`@oqs/liboqs-js`](https://www.npmjs.com/package/@oqs/liboqs-js) — for all three security levels (640, 976, 1344; ISO/IEC 18033-2:2006/Amd 2:2026 standardizes only the 976 and 1344 sets, so 640 is shown for comparison), plus real ML-KEM-768 for the hybrid walkthrough. For a changed ciphertext, implicit rejection returns an alternative shared secret. The exhibit compares it with Bob’s original secret and reports the result. The speed comparison is measured live in your browser. It is an educational tool: keys are ephemeral and in-memory — not a key-management system.

In the encapsulation exhibit, Bob’s secret belongs to the ciphertext he sent. Editing that ciphertext clears Alice’s previous result. Decapsulate the current bytes to compare the secrets again. Restoring the original ciphertext lets Alice recover the original shared secret.

## When to Use It

- **Long-term archive secrecy with maximum conservatism** — FrodoKEM avoids algebraic structure that could be vulnerable to future attacks, making it suitable when the threat horizon exceeds 20 years.
- **Hybrid KEM deployments** — Combine FrodoKEM with ML-KEM so that security holds if either assumption survives. The demo includes a hybrid KEM walkthrough.
- **Understanding LWE fundamentals** — The toy LWE exhibit (n=3, q=97) lets you explore modular arithmetic, noise injection, and Gaussian elimination interactively.
- **Comparing post-quantum KEM trade-offs** — Side-by-side size, speed, and security comparisons between FrodoKEM and ML-KEM with real specification data.
- **Do not use when bandwidth or key size is constrained** — FrodoKEM-976 public keys are ~15 KB versus ~1.2 KB for ML-KEM-768. For TLS or constrained devices, ML-KEM is the standard choice.
- Do NOT treat this as a key-management system — keys are ephemeral and in-memory; it is a teaching demo, not production key storage.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-frodo-vault](https://systemslibrarian.github.io/crypto-lab-frodo-vault/)**

Seven interactive exhibits: toy LWE problem with adjustable noise and animated matrix multiplication, real FrodoKEM key generation with a parameter size calculator, real encapsulation/decapsulation with a working tamper-rejection test, FrodoKEM vs ML-KEM comparison with a live in-browser benchmark and a real hybrid KEM derivation, error distribution sampling with failure probability visualization, post-quantum KEM landscape overview, and a sourced analysis of the global structured-vs-structureless lattice standards divide.

The live engine uses the few-ciphertext eFrodoKEM-AES variants. At dimensions 640, 976 and 1344 their ciphertexts are 9,720, 15,744 and 21,632 bytes. The reusable salted variants produce 9,752, 15,792 and 21,696 bytes.

The histogram draws one random 16-bit word per error and applies the distribution table for the selected parameter set. Across all 65,536 possible words, each signed bin has the mass in Table A.3. [FrodoKEM specification, §7.5 and Annex A](https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf)

The q=17 toy failure chart exhaustively counts both equally likely message bits and every equally likely integer error in the selected range. It shows exact finite probabilities, with nearest-message decoding on the circle and ties resolved to 0. It does not estimate real FrodoKEM failure rates. Unit and browser tests check independently enumerated outcome counts and the displayed percentages.

Each exhibit is built as a lesson, not just a panel: a stated learning goal up top, predict-before-you-run checkpoints with immediate feedback, a "you should now understand" recall summary at the bottom, a toy-LWE→real-FrodoKEM bridge, a stateful KEM data-flow diagram, a glossary, a common-misconceptions section, and evidence-category labels (published spec / standards decision / public statement / interpretation / unknown) on the geopolitics exhibit.

## What Can Go Wrong

- **CCA security depends on the FO transform** — raw LWE encryption is only CPA-secure; FrodoKEM's implicit rejection (returning a pseudorandom shared secret on a bad ciphertext) is what blocks chosen-ciphertext, decryption-failure, and plaintext-checking oracle attacks. Skip it and those oracles reopen.
- **Decryption failures are inherent** — LWE KEMs have a small nonzero chance both sides derive different secrets; parameters are tuned to make this negligible, and the FO transform must handle it correctly.
- **Non-constant-time decapsulation** — secret-dependent timing in error sampling or decoding leaks the key, the same class of bug as the timing/cache demos in this suite.
- **Weak Gaussian sampling or RNG** — the error distribution must be sampled correctly from strong randomness; biased noise weakens the underlying LWE hardness.
- **Shrinking keys for bandwidth** — FrodoKEM's large keys tempt parameter shortcuts; dropping below spec trades away the conservative margin that is the entire reason to choose Frodo over ML-KEM.

## Real-World Usage

- **Conservative, long-horizon PQC** — FrodoKEM was published as an ISO/IEC standard in June 2026 (ISO/IEC 18033-2:2006/Amd 2:2026) and is chosen for high-assurance and government contexts where structured-lattice risk is unacceptable. NIST did not select it: it was a Round 3 alternate and was not advanced to Round 4.
- **Hybrid key exchange** — paired with ML-KEM or ECDH so a session stays secure as long as either assumption holds.
- **Open Quantum Safe / liboqs** — FrodoKEM ships in liboqs and the OQS OpenSSL provider — the same library this demo runs as WebAssembly.
- **Archival confidentiality** — protecting data whose secrecy must outlast any plausible quantum timeline (harvest-now, decrypt-later).

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-frodo-vault
cd crypto-lab-frodo-vault
npm install
npm run dev
```

## Related Demos

- [crypto-lab-kyber-vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/) — ML-KEM (Kyber), the structured-lattice KEM Frodo is the conservative counterpart to.
- [crypto-lab-lwe-hints](https://systemslibrarian.github.io/crypto-lab-lwe-hints/) — how side-channel hints weaken an LWE instance.
- [crypto-lab-scloud-vault](https://systemslibrarian.github.io/crypto-lab-scloud-vault/) — another LWE-based KEM, for comparison of design choices.
- [crypto-lab-hybrid-guide](https://systemslibrarian.github.io/crypto-lab-hybrid-guide/) — how to combine a PQC KEM with a classical one safely.
- [crypto-lab-bike-vault](https://systemslibrarian.github.io/crypto-lab-bike-vault/) — a code-based KEM, the non-lattice alternative for algorithmic diversity.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
