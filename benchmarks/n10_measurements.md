# CPU-pinned real-STARK measurements (v15 guest, image_id 785326d1...)

Generated 2026-12-05 13:36 UTC by `benchmarks/run_measurements.sh`.

- **Guest:** v15, image_id `785326d1…` (`bin/gps-host`). Earlier results: `n10_measurements_v13.md` / `raw_v13/`, `n10_measurements_v14.md` / `raw_v14/`.
- **Real STARK proofs** (`dev_mode=false`), each pinned with `taskset -c 0-15`,
  `GPS_SEGMENT_PO2=19` (matches the canonical proofs; bounds peak RAM ~6.9 GB).
- Machine: 16-core CPU, 16 GB, shared with the live desktop session. Key configs n=10; PDF/cross-page n=3.
- Times are `metadata.proof_time_seconds` (the prover's measured elapsed, the same
  figure dissertation Table 6.3 reports).

| Configuration | n | Mean (s) | Std dev (s) | Min (s) | Max (s) |
|---------------|---|----------|-------------|---------|---------|
| 1-field (balance), Key Registry | 10 | 124.7 | 1.3 | 121.8 | 126.0 |
| 2-field (balance+holder), Key Registry | 10 | 125.6 | 0.2 | 125.2 | 125.8 |
| PDF NIF (1 field, FlateDecode) | 3 | 188.9 | 0.3 | 188.6 | 189.1 |
| Cross-page (balance + welcome, 2 pages) | 3 | 528.6 | 7.3 | 520.9 | 535.4 |

## Raw times

- **1-field (balance), Key Registry** (n=10): 121.8, 124.3, 124.0, 123.8, 126.0, 124.9, 125.1, 125.9, 125.8, 125.3
- **2-field (balance+holder), Key Registry** (n=10): 125.5, 125.2, 125.8, 125.3, 125.8, 125.5, 125.5, 125.7, 125.7, 125.8
- **PDF NIF (1 field, FlateDecode)** (n=3): 188.6, 189.1, 189.1
- **Cross-page (balance + welcome, 2 pages)** (n=3): 535.4, 529.4, 520.9

## Notes

- Run with a guard that waits for 5 GB free memory before each proof and stops at the first
  failure (an earlier attempt with the plain runner lost two-field runs to the kernel OOM killer
  when other applications took the memory). All 26 runs completed, 2026-12-05 12:17 to 13:35.
- `raw/*.detail` holds, per run: time (s), seal bytes, padded cycles, user cycles.
- The last run of each configuration is the shipped proof in `proofs/`.
