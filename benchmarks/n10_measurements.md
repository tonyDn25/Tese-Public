# CPU-pinned real-STARK measurements (v16 guest, image_id e9796f4d...)

Generated 2026-12-07 01:26 UTC by `benchmarks/run_measurements.sh`.

- **Guest:** v16, image_id `e9796f4d…` (`bin/gps-host`). Earlier results: `n10_measurements_v13.md` / `raw_v13/`, `n10_measurements_v14.md` / `raw_v14/`, `n10_measurements_v15.md` / `raw_v15/`.
- **Real STARK proofs** (`dev_mode=false`), each pinned with `taskset -c 0-15`,
  `GPS_SEGMENT_PO2=19` (matches the canonical proofs; bounds peak RAM ~6.9 GB).
- Machine: 16-core CPU, 16 GB, shared with the live desktop session. Key configs n=10; PDF/cross-page n=3.
- **1-field and 2-field runs interleaved** (1,2,1,2,...) so machine drift affects both equally; PDF and cross-page rows are from the preceding full run.
- Times are `metadata.proof_time_seconds` (the prover's measured elapsed, the same
  figure dissertation Table 6.3 reports).

| Configuration | n | Mean (s) | Std dev (s) | Min (s) | Max (s) |
|---------------|---|----------|-------------|---------|---------|
| 1-field (balance), Key Registry | 10 | 125.7 | 4.2 | 114.6 | 127.8 |
| 2-field (balance+holder), Key Registry | 10 | 126.6 | 2.4 | 119.8 | 127.8 |
| PDF NIF (1 field, FlateDecode) | 3 | 196.9 | 0.2 | 196.6 | 197.1 |
| Cross-page (balance + welcome, 2 pages) | 3 | 559.8 | 1.8 | 557.7 | 561.3 |

## Raw times

- **1-field (balance), Key Registry** (n=10): 114.6, 122.4, 126.4, 127.4, 127.5, 127.6, 127.6, 127.8, 127.6, 127.8
- **2-field (balance+holder), Key Registry** (n=10): 119.8, 126.1, 126.8, 127.3, 127.7, 127.8, 127.6, 127.6, 127.4, 127.8
- **PDF NIF (1 field, FlateDecode)** (n=3): 196.6, 197.1, 196.9
- **Cross-page (balance + welcome, 2 pages)** (n=3): 557.7, 561.3, 560.3
