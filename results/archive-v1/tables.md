### Table E2 - end-to-end encryption time, median ms (decryption in parentheses)

| Scheme | 1 KB | 10 KB | 100 KB | 1 MB | 10 MB | 100 MB |
|---|---|---|---|---|---|---|
| AES-GCM only (floor) | 0.14 (0.14) | 0.12 (0.12) | 0.16 (0.16) | 1.56 (1.54) | 13.40 (12.63) | 237.58 (252.07) |
| UG baseline (RSA-2048+AES-GCM) | 0.67 (0.68) | 0.78 (0.75) | 0.79 (0.76) | 2.91 (3.19) | 22.95 (23.96) | 258.06 (339.90) |
| ECC-AESGCM | 0.48 (0.45) | 0.52 (0.55) | 0.71 (0.67) | 2.51 (2.27) | 19.96 (19.77) | 206.44 (184.49) |
| ECC-CHACHA | 0.52 (0.51) | 0.49 (0.50) | 0.67 (0.64) | 2.86 (2.53) | 23.28 (21.02) | 274.44 (240.30) |
| PQH-AESGCM | 0.75 (0.65) | 0.73 (0.76) | 0.85 (0.77) | 2.60 (2.46) | 18.79 (17.55) | 226.21 (212.85) |
| PQH-CHACHA | 0.77 (0.60) | 0.80 (0.72) | 0.99 (0.98) | 3.11 (2.75) | 21.85 (24.12) | 259.66 (217.63) |

### Table E2b - ciphertext overhead in bytes (container + key block)

| Scheme | 1 KB | 10 KB | 100 KB | 1 MB | 10 MB | 100 MB |
|---|---|---|---|---|---|---|
| AES-GCM only (floor) | 28 | 28 | 28 | 28 | 28 | 28 |
| UG baseline (RSA-2048+AES-GCM) | 546 | 546 | 546 | 546 | 546 | 546 |
| ECC-AESGCM | 794 | 794 | 810 | 1,034 | 3,338 | 26,378 |
| ECC-CHACHA | 794 | 794 | 810 | 1,034 | 3,338 | 26,378 |
| PQH-AESGCM | 5,555 | 5,555 | 5,571 | 5,795 | 8,099 | 31,139 |
| PQH-CHACHA | 5,555 | 5,555 | 5,571 | 5,795 | 8,099 | 31,139 |

### Table E1 - primitive cost (median, microseconds) and sizes (bytes)

| Operation | median (us) | p95 (us) |
|---|---|---|
| X25519 keygen | 27.6 | 32.0 |
| X25519 DH | 54.8 | 67.4 |
| Ed25519 keygen | 29.5 | 33.1 |
| Ed25519 sign | 53.1 | 66.7 |
| Ed25519 verify | 87.3 | 100.6 |
| ML-KEM-768 keygen | 13.1 | 14.1 |
| ML-KEM-768 encaps | 13.1 | 14.0 |
| ML-KEM-768 decaps | 15.3 | 17.5 |
| ML-DSA-65 keygen | 27.5 | 32.7 |
| ML-DSA-65 sign | 63.7 | 166.5 |
| ML-DSA-65 verify | 27.3 | 33.3 |
| RSA-2048 keygen | 27493.6 | 74745.3 |
| RSA-2048-OAEP encrypt | 18.7 | 20.0 |
| RSA-2048-OAEP decrypt | 267.3 | 288.8 |
| RSA-2048-PSS sign | 273.8 | 298.1 |
| RSA-2048-PSS verify | 19.9 | 24.3 |
| RSA-3072 keygen | 107168.8 | 240093.3 |
| RSA-3072-OAEP encrypt | 35.0 | 50.0 |
| RSA-3072-OAEP decrypt | 749.9 | 795.8 |
| RSA-3072-PSS sign | 771.1 | 801.6 |
| RSA-3072-PSS verify | 41.0 | 54.6 |

| Primitive | public key | secret key | ciphertext / share | signature |
|---|---|---|---|---|
| X25519 | 32 | 32 | 32 | - |
| Ed25519 | 32 | 32 | - | 64 |
| ML-KEM-768 | 1184 | 2400 | 1088 | - |
| ML-DSA-65 | 1952 | 4032 | - | 3309 |
| RSA-2048 | 260 | - | 256 | 256 |
| RSA-3072 | 388 | - | 384 | 384 |

### Table E3 - peak resident memory during encryption (MB)

| File size | UG baseline | PQ-Cloud |
|---|---|---|
| 32 MB | 91 | 32 |
| 128 MB | 283 | 32 |
| 512 MB | 1051 | 32 |

### Table E4 - chunk-size sweep, PQH-AESGCM (64 MB file): encryption MB/s, decryption MB/s, overhead

| Chunk | enc MB/s | dec MB/s | overhead bytes |
|---|---|---|---|
| 4 KiB | 252 | 233 | 265,795 |
| 16 KiB | 366 | 368 | 69,188 |
| 64 KiB | 439 | 523 | 20,036 |
| 256 KiB | 509 | 494 | 7,749 |
| 1024 KiB | 569 | 541 | 4,678 |
| 4096 KiB | 464 | 473 | 3,910 |

### Table E5 - access-management cost

| File size | add recipient | soft revoke | hard revoke (re-encrypt) |
|---|---|---|---|
| 10 MB | 0.32 ms | 3.7 us | 36 ms |
| 100 MB | 0.32 ms | 3.6 us | 443 ms |

| Suite | recipients | encrypt 10 KB (ms) | key block (bytes) |
|---|---|---|---|
| ECC-AESGCM | 1 | 0.34 | 436 |
| ECC-AESGCM | 2 | 0.67 | 703 |
| ECC-AESGCM | 4 | 1.12 | 1,237 |
| ECC-AESGCM | 8 | 1.26 | 2,305 |
| ECC-AESGCM | 16 | 2.45 | 4,447 |
| ECC-AESGCM | 32 | 5.52 | 8,735 |
| ECC-AESGCM | 64 | 9.59 | 17,311 |
| PQH-AESGCM | 1 | 0.48 | 1,888 |
| PQH-AESGCM | 2 | 0.56 | 3,607 |
| PQH-AESGCM | 4 | 0.98 | 7,045 |
| PQH-AESGCM | 8 | 1.60 | 13,921 |
| PQH-AESGCM | 16 | 3.10 | 27,679 |
| PQH-AESGCM | 32 | 6.20 | 55,199 |
| PQH-AESGCM | 64 | 11.18 | 110,239 |

### Table E6a - audit cost (object 16.0 MB, 1024 chunks)

| samples k | time (ms) | bytes fetched | share of object |
|---|---|---|---|
| 4 | 4.8 | 102,020 | 0.6% |
| 16 | 18.2 | 298,820 | 1.8% |
| 64 | 73.7 | 1,086,020 | 6.5% |
| 256 | 474.3 | 4,234,820 | 25.2% |

### Table E6b - detection probability (empirical vs hypergeometric theory)

| corrupted chunks | k | trials | empirical | theory |
|---|---|---|---|---|
| 5 (0.5%) | 16 | 100 | 0.080 | 0.076 |
| 5 (0.5%) | 64 | 100 | 0.250 | 0.276 |
| 5 (0.5%) | 128 | 100 | 0.530 | 0.488 |
| 10 (1.0%) | 16 | 100 | 0.130 | 0.146 |
| 10 (1.0%) | 64 | 100 | 0.550 | 0.477 |
| 10 (1.0%) | 128 | 100 | 0.650 | 0.739 |
| 51 (5.0%) | 16 | 100 | 0.530 | 0.561 |
| 51 (5.0%) | 64 | 100 | 0.960 | 0.966 |
| 51 (5.0%) | 128 | 100 | 1.000 | 0.999 |

### Table E7a - cost-model accuracy on held-out sizes: MAPE 8.0%, p90 14.5% (n=60)

| file size | mean abs. error (%) |
|---|---|
| 10 KB | 6.2 |
| 100 KB | 5.7 |
| 500 KB | 8.3 |
| 5 MB | 12.1 |
| 20 MB | 7.8 |

### Table E7b - policy comparison on the simulated workload

| Policy | requests violating the security requirement | predicted total time (h) | suite overhead (MB) |
|---|---|---|---|
| Always ECC-AESGCM | 1146 (19.1%) | 31.954 | 5.7 |
| Always PQH-AESGCM | 0 (0.0%) | 31.958 | 39.2 |
| Adaptive (selector) | 0 (0.0%) | 31.957 | 27.2 |

| Object size | requests | time saving vs always-PQ | overhead-bytes saving | PQ chosen |
|---|---|---|---|---|
| <100 KB | 2380 | 17.5% | 68.4% | 20% |
| 100 KB-10 MB | 2156 | 0.0% | 8.8% | 90% |
| >10 MB | 1464 | 0.0% | 0.0% | 100% |

Measured crypto-only totals over 120 sampled requests: Always ECC-AESGCM 0.106 s, Always PQH-AESGCM 0.127 s, Adaptive (selector) 0.118 s

### Table E8 - active-attack matrix

| Attack | UG-style (RSA+AES-GCM, whole file) | Naive chunked AES-GCM | PQ-Cloud (PQH-AESGCM) |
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

### Measurement noise (this VM)

Coefficient of variation of repeated end-to-end timings (size >= 1 MB): median 8.2%, p90 32.1%, max 37.1%. Differences between schemes smaller than this should be treated as noise.

### Environment

```
{
 "cpu": "Intel(R) Xeon(R) Processor @ 2.10GHz",
 "logical_cpus": 1,
 "aes_ni": true,
 "sha_ni": true,
 "python": "3.12.3",
 "os": "Linux-6.18.44-fc-v180-x86_64-with-glibc2.39",
 "cryptography": "46.0.6",
 "date": "2026-10-28",
 "ram_mb": 3995,
 "liboqs": "0.14.0",
 "liboqs_python": "0.16.0.1"
}
```
