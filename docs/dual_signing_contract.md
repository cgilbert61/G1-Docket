# G1-Docket Post-Quantum Dual-Signing Contract

G1-Docket implements **dual-signed: Ed25519 + ML-DSA-65 (FIPS 204)** post-quantum signatures from the first record across attestation records, signed snapshots, prevalidator admission enforcement (`require_dual`), and WORM audit chains.

## Wire-Format Profile
- **`signing_profile` inside signed payload (`predicate.signing_profile`):** `"dual:ed25519+ml-dsa-65"`. Absent = legacy single-signed record. Present = verifier requires both classical and ML-DSA-65 valid; missing or tampered ML-DSA-65 fails closed.
- **DSSE `signatures[].alg`:** `"Ed25519"` (64 B) / `"ECDSA_P256_SHA256"` and `"ML-DSA-65"` (3,309 B, final NIST FIPS 204, `ctx = b""`).
- **`signature_basis` verdict field:** `"dual-verified"`, `"single-verified"`, or failure code (`dual-required`, `dual-missing-mldsa`, `dual-missing-ed25519`, `dual-invalid-mldsa`, `dual-invalid-ed25519`, `single-invalid`, `unsupported-signing-profile`).
- **Prevalidator admission policy:** `require_dual=True` (or `POD_REQUIRE_DUAL=true`) rejects legacy single-signed snapshots/attestations with `dual-required`.
- **Library:** Pure-Python `dilithium-py` (`ML_DSA_65`, final FIPS 204, `ctx = b""`, zero native binaries).
- **Golden Test Vector (FIPS 204, `ctx=""`):** 32-byte seed `000102...1f` -> `pk_sha256 = d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9`, `det_sig_sha256 = 8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7`.
