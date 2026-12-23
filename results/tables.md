### Table E2 - end-to-end encryption time, median ms (decryption in parentheses)

| Scheme | 10 KB | 1 MB | 10 MB |
|---|---|---|---|
| AES-GCM only (floor) | 0.20 (0.18) | 1.14 (0.90) | 11.91 (12.08) |
| UG baseline (RSA-2048+AES-GCM) | 0.42 (0.43) | 1.37 (1.90) | 15.77 (19.00) |
| ECC-AESGCM | 0.93 (0.97) | 2.13 (2.09) | 16.12 (15.55) |
| ECC-CHACHA | 0.91 (0.95) | 2.38 (2.38) | 17.63 (19.49) |

### Table E2b - ciphertext overhead in bytes (container + key block)

| Scheme | 10 KB | 1 MB | 10 MB |
|---|---|---|---|
| AES-GCM only (floor) | 28 | 28 | 28 |
| UG baseline (RSA-2048+AES-GCM) | 546 | 546 | 546 |
| ECC-AESGCM | 794 | 1,034 | 3,338 |
| ECC-CHACHA | 794 | 1,034 | 3,338 |

### Table E1 - primitive cost (median, microseconds) and sizes (bytes)

| Operation | median (us) | p95 (us) |
|---|---|---|
| X25519 keygen | 33.8 | 57.3 |
| X25519 DH | 62.8 | 101.9 |
| Ed25519 keygen | 34.4 | 35.0 |
| Ed25519 sign | 62.9 | 95.6 |
| Ed25519 verify | 103.6 | 138.3 |
| RSA-2048 keygen | 44532.8 | 80180.1 |
| RSA-2048-OAEP encrypt | 21.0 | 25.7 |
| RSA-2048-OAEP decrypt | 246.6 | 575.6 |
| RSA-2048-PSS sign | 254.6 | 588.6 |
| RSA-2048-PSS verify | 22.7 | 23.7 |
| RSA-3072 keygen | 145548.8 | 360659.1 |
| RSA-3072-OAEP encrypt | 42.5 | 70.0 |
| RSA-3072-OAEP decrypt | 710.4 | 783.0 |
| RSA-3072-PSS sign | 729.1 | 1020.0 |
| RSA-3072-PSS verify | 42.7 | 43.5 |

| Primitive | public key | secret key | ciphertext / share | signature |
|---|---|---|---|---|
| X25519 | 32 | 32 | 32 | - |
| Ed25519 | 32 | 32 | - | 64 |
| RSA-2048 | 260 | - | 256 | 256 |
| RSA-3072 | 388 | - | 384 | 384 |

### Table E3 - peak resident memory during encryption (MB); project suite: ECC-AESGCM

| File size | UG baseline | PQ-Cloud (ECC-AESGCM; classical fallback if liboqs is unavailable) |
|---|---|---|
| 16 MB | 131 | 99 |
| 64 MB | 227 | 99 |

### Table E4 - chunk-size sweep, ECC-AESGCM (16 MB file): encryption MB/s, decryption MB/s, overhead

| Chunk | enc MB/s | dec MB/s | overhead bytes |
|---|---|---|---|---|
| 4 KiB | 335 | 320 | 65,878 |
| 16 KiB | 499 | 501 | 16,727 |
| 64 KiB | 624 | 571 | 4,439 |
| 256 KiB | 614 | 617 | 1,368 |
| 1024 KiB | 617 | 616 | 601 |
| 4096 KiB | 473 | 502 | 409 |

### Table E5 - access-management cost

| File size | add recipient | soft revoke | hard revoke (re-encrypt) |
|---|---|---|---|
| 10 MB | 0.21 ms | 12.0 us | 31 ms |

| Suite | recipients | encrypt 10 KB (ms) | key block (bytes) |
|---|---|---|---|
| ECC-AESGCM | 1 | 0.23 | 436 |
| ECC-AESGCM | 2 | 0.34 | 703 |
| ECC-AESGCM | 4 | 0.55 | 1,237 |
| ECC-AESGCM | 8 | 1.00 | 2,305 |
| ECC-AESGCM | 16 | 1.93 | 4,447 |

### Table E6a - audit cost (object 4.0 MB, 256 chunks)

| samples k | time (ms) | bytes fetched | share of ciphertext size* |
|---|---|---|---|
| 4 | 0.9 | 66,807 | 1.6% |
| 16 | 1.8 | 265,399 | 6.3% |
| 64 | 4.4 | 1,057,271 | 25.2% |
| 256 | 13.1 | 4,215,095 | 100.4% |

*Audit bytes include sampled ciphertext chunks, Merkle proof-node ranges, and header/trailer metadata. The percentage is relative to the `data.pqc` ciphertext size only and can exceed 100% for small sample counts. This is a transparent bandwidth accounting measure, not a promise that the audit transfers less data than a full download for every `k`.

### Table E6b - detection probability (empirical vs hypergeometric theory)

| corrupted chunks | k | trials | empirical | theory |
|---|---|---|---|---|
| 1 (0.4%) | 16 | 12 | 0.167 | 0.062 |
| 1 (0.4%) | 64 | 12 | 0.250 | 0.250 |
| 1 (0.4%) | 128 | 12 | 0.417 | 0.500 |
| 3 (1.2%) | 16 | 12 | 0.250 | 0.177 |
| 3 (1.2%) | 64 | 12 | 0.417 | 0.580 |
| 3 (1.2%) | 128 | 12 | 0.833 | 0.876 |
| 13 (5.1%) | 16 | 12 | 0.500 | 0.577 |
| 13 (5.1%) | 64 | 12 | 1.000 | 0.979 |
| 13 (5.1%) | 128 | 12 | 1.000 | 1.000 |

### Table E7 - adaptive PQ selector benchmark

Skipped in this run because the native `liboqs` dependency was unavailable. Run `benchmarks/bench_selector.py` in a PQ-enabled environment before evaluating selector accuracy or citing its performance.

### Table E8 - active-attack matrix

| Attack | UG-style (RSA+AES-GCM, whole file) | Naive chunked AES-GCM | PQ-Cloud (ECC-AESGCM) |
|---|---|---|---|
| A1 bit flip in ciphertext | REJECTED | REJECTED | REJECTED |
| A10 swap in key block of another file | REJECTED | REJECTED | REJECTED |
| A2 truncate tail | REJECTED | undetected | REJECTED |
| A3 drop middle chunk | n/a | REJECTED | REJECTED |
| A4 reorder chunks | n/a | REJECTED | REJECTED |
| A5 duplicate chunk | n/a | REJECTED | REJECTED |
| A6 splice chunk from other file | n/a | REJECTED | REJECTED |
| A7 tamper signature / trailer | REJECTED | n/a (none exists) | REJECTED |
| A8 malicious recipient forges content | REJECTED | undetected | REJECTED |
| A9 suite downgrade in header | n/a | n/a | REJECTED |

### Measurement noise

Not reported: this run did not contain enough repetitions (n >= 5) for a stable variability summary. Use the full benchmark run before citing timing comparisons.

### Environment

```
{
 "cpu": "AMD EPYC 9V74 80-Core Processor",
 "logical_cpus": 5,
 "aes_ni": true,
 "sha_ni": true,
 "python": "3.13.5",
 "os": "Linux-6.18.55-x86_64-with-glibc2.41",
 "cryptography": "46.0.4",
 "date": "2026-10-29",
 "ram_mb": 5947,
 "liboqs": null
}
```
