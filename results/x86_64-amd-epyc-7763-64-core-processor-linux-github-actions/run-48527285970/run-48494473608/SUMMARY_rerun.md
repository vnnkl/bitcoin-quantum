# pq-bench summary

Host: `x86_64-amd-epyc-7763-64-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 122.7 | 122.5 | 124.3 | +25.7 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 706.9 | 684.6 | 763.0 | +337.0 | OK |
| native | Falcon-512 | 7 | 100 | 57.8 | 57.7 | 57.9 | +42.1 | OK |
| strict | ML-DSA-44 | 7 | 150 | 122.6 | 121.3 | 122.9 | +27.1 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 709.9 | 698.2 | 719.2 | +380.8 | OK |
| strict | Falcon-512 | 7 | 100 | 57.4 | 56.7 | 58.1 | +41.9 | OK |
