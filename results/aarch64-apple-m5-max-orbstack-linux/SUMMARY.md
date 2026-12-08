# pq-bench summary

Host: `aarch64-apple-m5-max-orbstack-linux`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 87.7 | 85.2 | 88.4 | +61.6 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 1024.4 | 935.2 | 1062.1 | +37.9 | OK |
| native | Falcon-512 | 7 | 100 | 54.2 | 53.2 | 55.6 | +44.4 | OK |
| strict | ML-DSA-44 | 7 | 150 | 113.9 | 111.7 | 142.9 | +7.1 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 1003.2 | 961.7 | 1106.5 | -6.5 | VIOLATION |
| strict | Falcon-512 | 7 | 100 | 68.3 | 67.6 | 73.6 | +26.4 | OK |

- strict / SLH-DSA-SHA2-128s: VIOLATION, recomputed fair weight exceeds assigned
