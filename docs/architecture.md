# System Architecture

## 1. Components and trust boundaries

PQ-Cloud has four functional layers:

1. **Identity and policy layer** — encrypted private identity files, public fingerprints, recipient policy, and local suite selection.
2. **Cryptographic container layer** — hybrid key establishment, AEAD chunk encryption, signed root, format parsing, and recipient key blocks.
3. **Vault/storage layer** — immutable encrypted data objects, mutable wrapped-key blocks, public audit index, metadata, and local or S3 storage.
4. **Interfaces and evaluation** — command-line client, Python library, managed-server Flask UI, tests, and benchmarks.

```mermaid
flowchart TB
  A[Sender identity and policy] --> B[Stream input in chunks]
  B --> C[AEAD encryption per chunk]
  C --> D[Ciphertext chunk hashes]
  D --> E[O(log n) Merkle accumulator]
  D --> F[Temporary leaf-hash spool]
  E --> G[Hybrid signature over header hash, root, count, length]
  F --> H[Disk-built preorder Merkle index]
  C --> I[data.pqc]
  G --> I
  J[File key] --> K[Per-recipient KEM + AEAD wrap]
  K --> L[keys.json]
  I --> M[Untrusted object storage]
  H --> M
  L --> M
  M --> N[Download: verify sender + key block + AEAD + root]
  M --> O[Audit: sample chunks + indexed proofs]
```

`data.pqc` is immutable after creation in the current logical model. `keys.json` changes when sharing or revoking a recipient. `tree.bin` is public verification metadata. `meta.json` is advisory and must not be used as an authority for security decisions.

## 2. Cryptographic suites

| Suite | Key establishment | Signature | AEAD |
|---|---|---|---|
| `ECC-AESGCM` | X25519 | Ed25519 | AES-256-GCM |
| `ECC-CHACHA` | X25519 | Ed25519 | ChaCha20-Poly1305 |
| `PQH-AESGCM` | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 | AES-256-GCM |
| `PQH-CHACHA` | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 | ChaCha20-Poly1305 |

The hybrid key-encapsulation key (KEK) is derived from the classical and PQ shared secrets using HKDF-SHA-256 with the suite, KEM ciphertexts, recipient public keys, and signed header context bound into the derivation context. A PQ-hybrid signature is accepted only if both Ed25519 and ML-DSA-65 verification succeed.

Using standardized primitives is a design choice, not a formal proof that the full protocol is secure. The ML-KEM/ML-DSA implementation depends on the installed `liboqs` version and platform build.

## 3. Upload sequence

1. The client generates a random 256-bit file key, 128-bit file ID, and 56-bit nonce prefix.
2. The client serializes a canonical JSON header containing suite, ID, chunk size, sender fingerprint, timestamp, and nonce prefix.
3. The header hash is used as AEAD associated data and bound into KEM and signature calculations.
4. Plaintext is read in at most `chunk_size` blocks. Each chunk is authenticated and encrypted using a per-chunk nonce and final-chunk flag.
5. The ciphertext leaf hash is fed into an incremental Merkle accumulator. When vault indexing is enabled, the hash is also appended to a temporary binary spool.
6. A hybrid/classical signature covers the header hash, Merkle root, chunk count, and plaintext length.
7. The file key is wrapped independently to every recipient's public identity. The resulting entries are stored in `keys.json`.
8. A preorder Merkle node index is built from the leaf spool and uploaded as `tree.bin`. The temporary spool is discarded.

## 4. Download sequence

1. Parse and structurally validate the container header and trailer with strict length/geometry checks.
2. Check the receiver's suite policy and compare the signed sender fingerprint to the expected sender identity.
3. Verify the sender signature over the header hash, root, chunk count, and plaintext length.
4. Validate that the key block belongs to this object and has the same suite as the signed header.
5. Locate the recipient's key entry and decapsulate/wrap-authenticate the file key.
6. Decrypt each chunk, checking its AEAD tag and accumulating ciphertext hashes.
7. Check the final chunk count, plaintext length, and computed Merkle root.
8. For file downloads, publish an output file atomically only after successful verification. Callers of the stream API must keep output private and discard it if any exception is raised.

## 5. Sharing and revocation

- **Share:** the holder unwraps the file key and creates a new recipient-specific key-wrapping entry. Ciphertext is unchanged.
- **Soft revoke:** remove a recipient entry from the current key block. A recipient who already copied the file key and ciphertext can still decrypt that copy.
- **Hard revoke / rotation:** decrypt the old object, re-encrypt under a fresh file key for the retained recipients, then delete the old object from the current backend namespace. This cannot erase old copies already downloaded by a former recipient, and object-store versioning/backups may retain old versions unless configured appropriately.

The current key block does not provide a trusted monotonic version anchor. An untrusted provider can replay an earlier valid key block, hide recipients, or cause denial of service. A future protocol version should add an authenticated manifest and rollback-detection mechanism anchored outside the untrusted store.

## 6. Indexed Merkle audit

`tree.bin` contains `2N-1` 32-byte hashes in preorder for `N` ciphertext chunks. The tree root is at node index 0. For a subtree of `n` leaves, the left child is at `node+1`; the right child is at `node+2*split(n)`, where `split(n)` is the largest power of two strictly below `n`.

The auditor fetches the signed header/trailer, checks the sender signature, chooses `k` distinct chunk indices, and fetches only those chunks plus proof nodes. Needed node indices for all challenges are deduplicated and consecutive ranges coalesced to limit request count. Proofs are verified against the signed root. A corrupt fraction `f` among `N` chunks, with `m=fN` corrupt chunks, is detected with probability `1 - C(N-m,k)/C(N,k)` under uniform sampling without replacement.

This is an integrity sampling audit. It does not guarantee that every unchallenged block can later be retrieved, and it does not constitute a proof of retrievability.

## 7. Complexity

Let `N` be the number of ciphertext chunks, `C` the chunk size, `k` the audit sample count, and `S` the object size.

| Operation | Time / I/O characteristics | Memory behavior |
|---|---|---|
| Encrypt/decrypt | O(S) cryptographic work | O(C + log N) retained data in the stream layer |
| Build Merkle index | O(N) hash/I/O work | O(log N) hashes, O(N) temporary index storage |
| Share | O(R) key-block serialization plus recipient KEM for new identities | O(R) key-block memory, where R is recipient count |
| Soft revoke | O(R) key-block processing | O(R) key-block memory |
| Audit | O(k log N) proof nodes in the worst case, plus sampled ciphertext | O(k log N) challenge/proof bookkeeping |

The index uses more storage than a leaf-only list (about 64 bytes per chunk before object overhead), in exchange for efficient proof retrieval without fetching the entire list on every audit. Range request latency and object-store request pricing should be included in cloud benchmarks.
