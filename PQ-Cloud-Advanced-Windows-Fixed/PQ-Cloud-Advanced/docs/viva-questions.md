# Project Viva: Suggested Questions and Answers

## 1. What problem does PQ-Cloud solve?
It explores how files can be encrypted before cloud storage and verified after storage, while combining classical and standardized post-quantum cryptographic components. It also supports multiple recipients and sampled integrity checks.

## 2. Why hybrid cryptography instead of only post-quantum cryptography?
A hybrid KEM combines X25519 and ML-KEM-768 shared secrets. This can provide resilience if at least one component remains secure under the stated composition assumptions, while retaining a well-studied classical component. The actual security of the combined protocol still depends on its design and implementation.

## 3. Which standards define ML-KEM-768 and ML-DSA-65?
ML-KEM is specified in NIST FIPS 203 and ML-DSA in NIST FIPS 204. Using these algorithms does not mean this Python project is a FIPS-validated cryptographic module.

## 4. What does AEAD provide?
Authenticated encryption with associated data provides confidentiality and integrity for each chunk. The header hash is supplied as associated data so a chunk cannot be moved to a different header context without authentication failure.

## 5. Why encrypt in chunks?
Chunking bounds the working buffer and supports large-file streaming. Each chunk can be authenticated independently, while the final signed Merkle root and file lengths bind the complete object together.

## 6. Why is the final-chunk flag used in the nonce?
It distinguishes the terminal authenticated chunk from an intermediate chunk. Together with physical length checks, AEAD verification, and the signed Merkle root, it helps reject truncation and chunk-structure manipulation.

## 7. What is a Merkle tree?
It recursively hashes child nodes until one root represents the ordered leaves. Inclusion proofs allow a verifier to validate a selected leaf against that root without retrieving all leaves.

## 8. Why does the project use an incremental Merkle accumulator?
A Python list of every 32-byte leaf hash grows linearly with the number of chunks. The accumulator retains only a logarithmic number of subtree hashes while streaming.

## 9. Why does `tree.bin` contain nearly two hashes per chunk?
The preorder index stores each leaf and each internal node, for `2N-1` hashes. This increases metadata storage but permits random-access proof retrieval without fetching all leaf hashes for each audit.

## 10. What is the difference between an integrity audit and a proof of retrievability?
The audit samples chunks and verifies their inclusion against a signed root. A successful sample increases confidence in the challenged data but does not prove that every unchallenged block can be recovered later.

## 11. What is soft revocation?
It removes a recipient's wrapped file-key entry from the current key block. It does not erase a file key or ciphertext that the recipient previously copied.

## 12. What is hard revocation?
It re-encrypts the plaintext under a fresh file key for the recipients who retain access and deletes the old object from the current storage namespace. Old downloaded copies and backups cannot be remotely erased.

## 13. Why does the signature cover the Merkle root?
The root commits to the ordered ciphertext chunks. A signature over the header hash, root, chunk count, and plaintext length authenticates the sender's claim about the complete object.

## 14. Why is the key block separate from the data object?
The same encrypted file can be shared with additional recipients without re-encrypting the entire ciphertext. Only the recipient-specific wrapped-key list changes.

## 15. Does a signature on the object prevent key-block rollback?
No. The current signature covers the data header and ciphertext root, not a monotonic recipient-manifest version. An old valid key block could be replayed. A future design needs a trusted version anchor or transparency mechanism.

## 16. Is the Flask application zero-knowledge?
No. It processes plaintext and unlocked identities on the server. For confidentiality against the server operator, encryption and decryption must happen on client devices, with the server storing ciphertext only.

## 17. What is the purpose of a receiver-side PQ policy?
It prevents a receiver that requires post-quantum protection from accepting a classical-only suite through downgrade or configuration mismatch.

## 18. Why does the project support AES-GCM and ChaCha20-Poly1305?
Both are standard AEAD choices. Their performance varies with CPU support, platform, and workload; the benchmark suite measures rather than assumes a universal winner.

## 19. What does the adaptive selector do?
It calibrates local runtime cost and selects among available suites subject to a security policy based on configurable lifetime, migration, threat, and quantum-horizon assumptions. The horizon is a scenario parameter, not a scientific prediction.

## 20. Why is the sender identity fingerprint important?
It binds an expected public-key bundle to a stable digest. The fingerprint alone does not prove a person's real-world identity; public-key distribution must be authenticated out of band or through a stronger directory/PKI.

## 21. How does the project defend against chunk reordering?
The nonce incorporates the chunk index and final flag, and the AEAD associated data binds the chunk to the header. Reordering changes the nonce position and should cause tag verification to fail; the root check further binds the exact ordered ciphertext stream.

## 22. Why does the decrypt-to-file helper use a temporary file?
The final Merkle-root verification happens only after all chunks have been processed. Writing to a private temporary file and atomically publishing it after successful verification prevents an invalid partial plaintext from appearing at the requested destination path.

## 23. What attacks are tested?
The tests include tampering with header, ciphertext, chunk order/count, trailer, signature, key block, and file boundaries; they also cover recipient access, revocation, malformed input, and Merkle inclusion proof behavior.

## 24. Do passing tests prove the system is secure?
No. Tests show behavior for the cases exercised. They do not prove that the protocol has no unknown flaws or replace formal analysis, dependency review, and independent security testing.

## 25. What is the next research improvement?
The project should be evaluated against fair baselines for audit bytes, request count, latency, memory, and detection probability. A literature review is also needed to establish a defensible novelty claim.
