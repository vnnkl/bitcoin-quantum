# pq-bench summary

Host: `x86_64-amd-epyc-7763-64-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 122.6 | 122.0 | 123.1 | +26.9 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 720.1 | 689.3 | 760.8 | +339.2 | OK |
| native | Falcon-512 | 7 | 100 | 57.7 | 57.0 | 58.1 | +41.9 | OK |
| strict | ML-DSA-44 | 7 | 150 | 122.9 | 122.1 | 124.6 | +25.4 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 732.0 | 656.4 | 779.3 | +320.7 | OK |
| strict | Falcon-512 | 7 | 100 | 58.1 | 57.9 | 58.3 | +41.7 | OK |
