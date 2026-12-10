# pq-bench summary

Host: `x86_64-amd-epyc-9v45-96-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 152.6 | 145.7 | 158.9 | -8.9 | VIOLATION |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 637.0 | 591.2 | 711.2 | +388.8 | OK |
| native | Falcon-512 | 7 | 100 | 60.3 | 57.7 | 62.2 | +37.8 | OK |
| strict | ML-DSA-44 | 7 | 150 | 118.8 | 115.9 | 125.3 | +24.7 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 656.5 | 627.9 | 686.6 | +413.4 | OK |
| strict | Falcon-512 | 7 | 100 | 57.7 | 56.5 | 61.2 | +38.8 | OK |

- native / ML-DSA-44: VIOLATION, recomputed fair weight exceeds assigned
