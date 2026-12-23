# Research Plan and Paper Outline

## Candidate research title

**Scalable Integrity Auditing for Hybrid Post-Quantum Encrypted Cloud Objects Using Indexed Merkle Proofs**

Alternative broader title: **PQ-Cloud: A Policy-Aware Hybrid Post-Quantum Encryption Architecture for Cloud File Storage**.

The focused audit title is likely to be easier to defend experimentally because it identifies one measurable engineering contribution. Do not claim novelty until the related-work search has been completed.

## Research problem

Encrypted cloud-storage clients need to verify ciphertext integrity without trusting the storage provider and without downloading every object. A naive sample-based implementation that retrieves a full leaf-hash list on every audit defeats part of the intended scalability benefit. This implementation builds a disk-backed Merkle node index and fetches only sampled ciphertext chunks and their proof nodes, coalescing contiguous node ranges.

## Research questions

- **RQ1:** How does indexed proof retrieval change audit bandwidth and latency compared with full leaf-list retrieval as the chunk count grows?
- **RQ2:** How do sample count, corrupted-chunk fraction, and object-store request latency affect measured detection probability and audit cost?
- **RQ3:** What storage-overhead trade-off does the preorder node index introduce compared with storing only leaf hashes?
- **RQ4:** How does chunk size affect encryption throughput, memory consumption, ciphertext overhead, and audit granularity?

## Contributions to evaluate (not assumed results)

1. A bounded-RAM streaming Merkle-root implementation.
2. A disk-built preorder Merkle index for range-based proof retrieval.
3. A challenge audit implementation that batches shared proof-node reads for multiple samples.
4. An experimental evaluation of network bytes, request count, latency, storage overhead, and detection probability.
5. Integration with hybrid classical/post-quantum suites and multi-recipient cloud object storage.

These are implementation contributions. A literature review is required to establish whether they are new and to identify the strongest baseline.

## Baselines

At minimum compare:

- **Baseline A:** Fetch the complete leaf-hash list and locally build proofs (the earlier project implementation, archived only as a code/reference baseline).
- **Baseline B:** Download and hash the complete ciphertext object.
- **Proposed:** Fetch `k` random ciphertext chunks and only the required indexed Merkle proof nodes.
- **Optional:** A well-described published cloud auditing or authenticated-data-structure scheme, if a correct implementation and fair comparison are available.

Do not compare implementations using different threat assumptions without explaining the mismatch.

## Experimental design

1. Fix Python, OS, CPU, RAM, cryptography version, `liboqs` version, and object-store configuration.
2. Use at least three repeats per parameter point for a smoke test and substantially more (e.g., 20-30) for final latency estimates where feasible.
3. Evaluate local storage and S3-compatible storage separately. Run local performance tests on an idle machine; include a network-latency experiment for object storage.
4. Sweep file sizes (e.g., 1 MiB, 10 MiB, 100 MiB, 1 GiB where resources allow), chunk sizes (64 KiB, 256 KiB, 1 MiB), and sample counts (`k` = 1, 4, 16, 64, 256).
5. Corrupt controlled fractions of chunks, repeat random seeds, and compare observed detections with the hypergeometric probability for sampling without replacement.
6. Record median, standard deviation or interquartile range, p95, 95% confidence intervals where appropriate, bytes fetched, request count, and peak memory. Avoid claiming a meaningful improvement when the difference is within measurement noise.
7. Validate complete decrypted files with a full-file SHA-256 comparison, not a short prefix.
8. Publish scripts, machine-readable JSON results, environment information, and exact commands. Label any unavailable PQ paths rather than silently substituting classical results.

## Paper outline

1. Abstract (problem, design, measurable result, limitation).
2. Introduction and motivation.
3. Related work (client-side encryption, post-quantum migration, Merkle audit/proof systems).
4. Threat model and design goals.
5. PQ-Cloud architecture and data format.
6. Indexed Merkle proof construction and audit algorithm.
7. Implementation and reproducibility environment.
8. Experimental methodology.
9. Results: audit bandwidth/latency, detection probability, memory, storage overhead, chunk-size effects.
10. Security discussion and limitations.
11. Conclusion and future work.

## Novelty and claims discipline

Combining standardized algorithms does not automatically make an original research contribution. The primary claim should be tied to the design or measured improvement that the experiments substantiate. Do not say the system is quantum-proof, unbreakable, formally proven, FIPS-validated, production-ready, or zero-knowledge unless the exact claim is justified by independently verifiable evidence.

## Suggested publication workflow

First complete and freeze the implementation; next reproduce all tests and measurements; then search recent papers and standards, compare with related work, and identify the specific gap. Write the paper only after the methods and results are stable. Seek supervisor feedback and independent technical review before submitting. Avoid submitting the same manuscript simultaneously to multiple venues.
