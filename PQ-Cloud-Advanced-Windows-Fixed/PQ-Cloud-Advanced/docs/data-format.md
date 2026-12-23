# PQC1 Container and Key-Block Format

This document describes the current version-1 container. All integers are unsigned big-endian values unless noted. Hashes are SHA-256 digests. JSON objects are serialized with sorted keys and compact separators before their bytes are hashed.

## Data object layout

```text
+-------------------------------+
| magic: "PQC1" (4 bytes)       |
+-------------------------------+
| header_length: u32            |
+-------------------------------+
| canonical JSON header         |
+-------------------------------+
| AEAD ciphertext chunk 0       |
| ...                           |
| AEAD ciphertext chunk N-1     |
+-------------------------------+
| Merkle root: 32 bytes         |
| chunk_count: u64              |
| plaintext_length: u64         |
| signature_length: u32         |
| signature block               |
+-------------------------------+
| trailer_length: u32           |
+-------------------------------+
```

The fixed trailer prefix is 52 bytes: 32 root bytes, two 8-byte integers, and one 4-byte signature length. The final `trailer_length` does not include its own four bytes.

## Header

The canonical JSON header contains:

- `v`: format version (`1`)
- `suite`: one of the names in `pqcloud/suites.py`
- `file_id`: base64-encoded random 16-byte ID
- `chunk_size`: integer from 1 through the configured maximum
- `nonce_prefix`: base64-encoded 7-byte random prefix
- `sender`: 64-character lowercase hexadecimal public-identity fingerprint
- `created`: Unix timestamp integer

The header hash is:

```text
HH = SHA256("PQC1" || u32(header_length) || header_bytes)
```

## Chunk encryption

The file key is 32 random bytes. A stream key is derived with HKDF-SHA-256 using the file ID as salt and a suite-specific context. For chunk `i`, the 12-byte nonce is:

```text
nonce_i = nonce_prefix[7] || uint32_be(i) || last_flag[1]
```

`last_flag` is `0x01` for the final chunk and `0x00` otherwise. The associated data is `HH`. Each chunk uses AES-256-GCM or ChaCha20-Poly1305, whose ciphertext includes a 16-byte authentication tag. Empty plaintext still produces one authenticated empty chunk.

## Merkle tree and signature

For ciphertext chunk `ct_i`:

```text
leaf_i = SHA256(0x00 || ct_i)
node   = SHA256(0x01 || left_hash || right_hash)
```

The tree uses the largest-power-of-two split used by Certificate Transparency. The signed message is domain-separated:

```text
SIG_DOMAIN = "PQC1-SIG-v1"
message = SIG_DOMAIN || HH || MerkleRoot || u64(chunk_count) || u64(plaintext_length)
```

The signature block is encoded as `u16(ed25519_length) || ed25519_signature || u16(pq_length) || pq_signature`. A classical suite requires a valid Ed25519 signature and an empty PQ signature. A PQ-hybrid suite requires both a valid Ed25519 signature and a valid ML-DSA-65 signature.

The parser validates header/trailer size limits, required field dimensions, chunk count vs. ciphertext length, and plaintext length vs. the AEAD tag overhead before decryption.

## `keys.json`

The key block contains `v`, `suite`, `file_id`, `header_hash`, and a `recipients` array. Each recipient entry contains its fingerprint/name, an ephemeral X25519 public key, the ML-KEM ciphertext (empty for classical suites), a random AEAD nonce, and the wrapped 32-byte file key.

The KEM-derived key-encryption key is bound to the suite, both KEM ciphertexts, the recipient public keys, and `HH`. The wrapped key's AEAD associated data binds `HH` and the recipient fingerprint. The data header signature does not sign the mutable recipient list. Consequently, recipient removal/addition can be performed without changing the ciphertext, but the current format does not provide trusted anti-rollback protection for key-block versions.

## Vault objects

```text
objects/<object-id>/data.pqc   encrypted data container
objects/<object-id>/keys.json  recipient-specific wrapped file keys
objects/<object-id>/tree.bin   preorder Merkle node index (2N-1 hashes)
objects/<object-id>/meta.json  advisory metadata, not trusted for security
 directory/<fingerprint>.json  public identity record
```

`tree.bin` stores internal and leaf hashes in preorder, making sibling-node hashes addressable by deterministic offsets. It is not a secret and is not trusted blindly: each sampled proof is checked against the root signed inside `data.pqc`.
