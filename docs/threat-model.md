# Threat Model and Security Claims

## Assets

- Plaintext file contents.
- Random per-file encryption keys and long-term private identities.
- Integrity and authenticity of encrypted objects.
- Recipient access configuration.
- Availability of stored files and metadata.

## Adversary assumptions

The cloud/object-storage provider may be curious, may return stale or corrupted objects, may omit data, and may attempt to modify, reorder, truncate, replace, or replay stored ciphertext and associated metadata. A network attacker may observe the storage traffic unless TLS is used. A recipient may retain anything they legitimately decrypt.

The base cryptographic assumptions are those of X25519, Ed25519, ML-KEM-768, ML-DSA-65, HKDF-SHA-256, AES-256-GCM, ChaCha20-Poly1305, and SHA-256 as implemented in the selected libraries. This document is not a proof that the composed protocol meets a formal security definition.

## Intended guarantees

| Goal | Mechanism | Boundary / caveat |
|---|---|---|
| File confidentiality against a storage-only attacker | Random file key + AEAD + recipient-specific wrapped key | Assumes endpoint and recipient private keys remain safe |
| PQ-oriented key establishment | X25519 + ML-KEM-768 hybrid KEM | Depends on correct, current `liboqs` build |
| Sender authenticity | Header-bound signature; PQ suites require both signatures | Sender public-key fingerprint must be authenticated independently |
| Chunk tampering detection | Per-chunk AEAD and final whole-object Merkle verification | Stream API may have emitted plaintext to its caller before a late failure; caller must discard output on error |
| Truncation/reordering detection | Chunk nonce counter/final flag, lengths, AEAD and signed Merkle root | Invalid data must be rejected, not silently recovered |
| Cloud integrity sampling | Signed root plus Merkle inclusion proofs | Probabilistic; not a proof of retrievability |
| Current-recipient confidentiality | Wrapped-key list in key block | No trusted anti-rollback anchor in the current protocol |

## Non-goals and known limitations

1. **Web server compromise:** the Flask demo processes plaintext and unlocked private keys. It is not zero-knowledge. For confidentiality against the server operator, encrypt on the client and use the storage API only for encrypted objects.
2. **Endpoint compromise:** malware or an administrator on the sending/receiving endpoint can read plaintext or unlocked keys.
3. **Recipient clawback:** soft revoke cannot delete knowledge a recipient already obtained. Hard rotation protects the new object but cannot erase old copies, backups, or object-store versions.
4. **Rollback protection:** a storage provider may replay a previously valid key block. The current format does not include a trusted, monotonic recipient-manifest version.
5. **Availability:** an attacker may delete objects or deny requests. Integrity checks detect some corruption; they cannot force an untrusted provider to return missing data.
6. **Traffic/metadata privacy:** object size, timing, chunk count, suite, sender fingerprint, and object label may be visible. No padding or traffic-flow hiding is implemented.
7. **PKI / identity binding:** a fingerprint identifies a public key bundle but does not prove the real-world identity of its owner. Current directory resolution is trust-on-first-use.
8. **Constant-time / certification claims:** `liboqs` and the surrounding Python code have not been audited for every platform, are not claimed to be a FIPS-validated module, and are not represented as constant-time across all deployments.
9. **Formal proofs:** no formal protocol proof is provided. Attack tests are evidence for tested cases only, not proof of absence of flaws.

## Security-sensitive implementation rules

- Do not ignore a `PQCloudError`, `IntegrityError`, or `AuthenticationError` and continue using partially decrypted output.
- Do not use `decrypt_stream()` with a publicly visible output sink; use `decrypt_file()` or keep a private temporary stream until it returns successfully.
- Keep private identity files with restrictive filesystem permissions and protect passphrases.
- Use TLS for networked storage and the web interface; do not put cloud credentials in source code.
- Use a receiver-side `Policy(require_pq=True)` where classical fallback is not allowed.
- Do not state that a quantum computer will be available on any specific date. The selector's horizon is a configurable scenario assumption.

## Production-readiness checklist

Before production use, require independent cryptographic review, dependency pinning and provenance, operating-system key protection, shared rate-limiting, CSRF/session review, an authenticated identity directory, rollback-safe recipient manifests, backup/versioning policy for revocation, a deployment hardening guide, operational monitoring, and disaster-recovery tests. This repository is currently an academic prototype and does not claim to meet that bar.
