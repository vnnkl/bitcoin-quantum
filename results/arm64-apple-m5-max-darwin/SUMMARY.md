# pq-bench summary

Host: `arm64-apple-m5-max-darwin`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 75.3 | 72.3 | 76.1 | +73.9 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 981.4 | 899.5 | 1019.1 | +80.9 | OK |
| native | Falcon-512 | 7 | 100 | 62.7 | 60.2 | 65.0 | +35.0 | OK |
| strict | ML-DSA-44 | 7 | 150 | 104.6 | 102.1 | 107.8 | +42.2 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 988.6 | 951.7 | 1044.4 | +55.6 | OK |
| strict | Falcon-512 | 7 | 100 | 81.1 | 78.6 | 83.1 | +16.9 | OK |
