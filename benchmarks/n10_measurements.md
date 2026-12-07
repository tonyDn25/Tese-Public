# CPU-pinned real-STARK measurements (v16 guest, image_id e9796f4d...)

Generated 2026-12-07 00:11 UTC by `benchmarks/run_measurements.sh`.

- **Guest:** v16, image_id `e9796f4d…` (`bin/gps-host`). Earlier results: `n10_measurements_v13.md` / `raw_v13/`, `n10_measurements_v14.md` / `raw_v14/`, `n10_measurements_v15.md` / `raw_v15/`.
- **Real STARK proofs** (`dev_mode=false`), each pinned with `taskset -c 0-15`,
  `GPS_SEGMENT_PO2=19` (matches the canonical proofs; bounds peak RAM ~6.9 GB).
- Machine: 16-core CPU, 16 GB, shared with the live desktop session. Key configs n=10; PDF/cross-page n=3.
- Times are `metadata.proof_time_seconds` (the prover's measured elapsed, the same
  figure dissertation Table 6.3 reports).

| Configuration | n | Mean (s) | Std dev (s) | Min (s) | Max (s) |
|---------------|---|----------|-------------|---------|---------|
| 1-field (balance), Key Registry | 10 | 120.8 | 2.7 | 115.0 | 124.9 |
| 2-field (balance+holder), Key Registry | 10 | 129.3 | 1.5 | 126.3 | 130.9 |
| PDF NIF (1 field, FlateDecode) | 3 | 196.9 | 0.2 | 196.6 | 197.1 |
| Cross-page (balance + welcome, 2 pages) | 3 | 559.8 | 1.8 | 557.7 | 561.3 |

## Raw times

- **1-field (balance), Key Registry** (n=10): 115.0, 118.7, 119.4, 120.1, 121.2, 121.1, 121.3, 122.5, 123.4, 124.9
- **2-field (balance+holder), Key Registry** (n=10): 126.3, 127.7, 128.5, 128.8, 129.5, 129.5, 130.2, 130.4, 130.9, 130.9
- **PDF NIF (1 field, FlateDecode)** (n=3): 196.6, 197.1, 196.9
- **Cross-page (balance + welcome, 2 pages)** (n=3): 557.7, 561.3, 560.3
