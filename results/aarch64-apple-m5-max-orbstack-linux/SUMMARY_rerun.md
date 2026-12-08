# pq-bench summary

Host: `aarch64-apple-m5-max-orbstack-linux`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 88.5 | 87.5 | 89.5 | +60.5 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 1027.5 | 991.0 | 1110.1 | -10.1 | VIOLATION |
| native | Falcon-512 | 7 | 100 | 54.4 | 53.5 | 55.7 | +44.3 | OK |
| strict | ML-DSA-44 | 7 | 150 | 112.9 | 112.1 | 114.5 | +35.5 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 1046.5 | 972.5 | 1069.9 | +30.1 | OK |
| strict | Falcon-512 | 7 | 100 | 67.9 | 67.7 | 68.5 | +31.5 | OK |

- native / SLH-DSA-SHA2-128s: VIOLATION, recomputed fair weight exceeds assigned
