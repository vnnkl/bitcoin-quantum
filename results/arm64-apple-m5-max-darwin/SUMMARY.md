# pq-bench summary

Host: `arm64-apple-m5-max-darwin`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 74.6 | 73.2 | 74.9 | +75.1 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 999.1 | 896.0 | 1052.4 | +47.6 | OK |
| native | Falcon-512 | 7 | 100 | 63.3 | 61.9 | 64.1 | +35.9 | OK |
| strict | ML-DSA-44 | 7 | 150 | 105.3 | 102.4 | 107.3 | +42.7 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 967.3 | 940.8 | 1031.1 | +68.9 | OK |
| strict | Falcon-512 | 7 | 100 | 80.2 | 79.6 | 82.4 | +17.6 | OK |
