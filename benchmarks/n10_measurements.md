# CPU-pinned real-STARK measurements (v14 guest, image_id 7e868d3f...)

Generated 2026-12-04 23:50 UTC by `benchmarks/run_measurements.sh`.

- **Guest:** v14, image_id `7e868d3f…` (`bin/gps-host`). The v13 results are kept in `n10_measurements_v13.md` and `raw_v13/`.
- **Real STARK proofs** (`dev_mode=false`), each pinned with `taskset -c 0-15`,
  `GPS_SEGMENT_PO2=19` (matches the canonical proofs; bounds peak RAM ~6.9 GB).
- Machine: 16-core CPU, 16 GB, shared with the live desktop session. Key configs n=10; PDF/cross-page n=3.
- Times are `metadata.proof_time_seconds` (the prover's measured elapsed, the same
  figure dissertation Table 6.3 reports).

| Configuration | n | Mean (s) | Std dev (s) | Min (s) | Max (s) |
|---------------|---|----------|-------------|---------|---------|
| 1-field (balance), Key Registry | 10 | 124.8 | 2.5 | 118.7 | 127.6 |
| 2-field (balance+holder), Key Registry | 8 | 126.6 | 0.8 | 125.7 | 128.1 |
| PDF NIF (1 field, FlateDecode) | 3 | 184.5 | 5.3 | 178.4 | 187.7 |
| Cross-page (balance + welcome, 2 pages) | 3 | 537.2 | 2.4 | 534.6 | 539.3 |

## Raw times

- **1-field (balance), Key Registry** (n=10): 118.7, 125.2, 126.2, 123.9, 124.6, 124.0, 125.6, 127.6, 126.8, 125.9
- **2-field (balance+holder), Key Registry** (n=8): 125.7, 125.8, 126.2, 126.3, 126.3, 126.6, 128.1, 127.6
- **PDF NIF (1 field, FlateDecode)** (n=3): 178.4, 187.7, 187.4
- **Cross-page (balance + welcome, 2 pages)** (n=3): 534.6, 539.3, 537.8

## Notes

- 2-field is n=8: runs 9 and 10 (22:46, 22:47 UTC) were killed by the kernel OOM killer when other
  applications took the memory. From then on, the original runner logged failures for PDF and
  cross-page as well. Those three-run sets were re-run with a guard that waits for 6 GB free before
  each proof (`benchmarks/raw/{pdf,crosspage}.{log,detail}`, 23:12 to 23:48 UTC).
- `raw/*.detail` holds, per run: time (s), seal bytes, padded cycles, user cycles.
