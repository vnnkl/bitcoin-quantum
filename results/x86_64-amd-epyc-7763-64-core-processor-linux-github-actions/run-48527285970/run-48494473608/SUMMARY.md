# pq-bench summary

Host: `x86_64-amd-epyc-7763-64-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 122.6 | 122.3 | 123.3 | +26.7 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 725.3 | 690.5 | 759.9 | +340.1 | OK |
| native | Falcon-512 | 7 | 100 | 58.0 | 56.7 | 58.3 | +41.7 | OK |
| strict | ML-DSA-44 | 7 | 150 | 122.8 | 122.5 | 124.2 | +25.8 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 751.2 | 665.6 | 759.7 | +340.3 | OK |
| strict | Falcon-512 | 7 | 100 | 58.0 | 57.3 | 58.9 | +41.1 | OK |
