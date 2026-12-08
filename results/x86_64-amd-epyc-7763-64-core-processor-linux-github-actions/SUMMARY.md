# pq-bench summary

Host: `x86_64-amd-epyc-7763-64-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 122.4 | 121.7 | 123.4 | +26.6 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 710.6 | 692.3 | 745.4 | +354.6 | OK |
| native | Falcon-512 | 7 | 100 | 57.9 | 57.4 | 58.9 | +41.1 | OK |
| strict | ML-DSA-44 | 7 | 150 | 122.9 | 122.4 | 126.3 | +23.7 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 707.8 | 670.9 | 725.5 | +374.5 | OK |
| strict | Falcon-512 | 7 | 100 | 58.0 | 57.5 | 61.3 | +38.7 | OK |
