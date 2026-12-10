# pq-bench summary

Host: `x86_64-amd-epyc-9v45-96-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 154.0 | 148.5 | 163.1 | -13.1 | VIOLATION |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 650.5 | 571.7 | 717.1 | +382.9 | OK |
| native | Falcon-512 | 7 | 100 | 60.8 | 54.9 | 64.9 | +35.1 | OK |
| strict | ML-DSA-44 | 7 | 150 | 118.7 | 114.7 | 122.5 | +27.5 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 641.4 | 622.8 | 689.7 | +410.3 | OK |
| strict | Falcon-512 | 7 | 100 | 57.3 | 53.4 | 60.4 | +39.6 | OK |

- native / ML-DSA-44: VIOLATION, recomputed fair weight exceeds assigned
