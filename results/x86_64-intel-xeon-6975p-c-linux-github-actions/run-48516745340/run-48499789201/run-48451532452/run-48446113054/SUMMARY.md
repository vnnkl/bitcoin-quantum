# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 3 | 150 | 121.2 | 120.9 | 121.4 | +28.6 | INCONCLUSIVE |
| native | SLH-DSA-SHA2-128s | 3 | 1100 | 957.2 | 935.1 | 976.6 | +123.4 | INCONCLUSIVE |
| native | Falcon-512 | 3 | 100 | 60.1 | 59.7 | 60.2 | +39.8 | INCONCLUSIVE |
| strict | ML-DSA-44 | 3 | 150 | 121.3 | 121.2 | 121.4 | +28.6 | INCONCLUSIVE |
| strict | SLH-DSA-SHA2-128s | 3 | 1100 | 906.2 | 900.5 | 938.0 | +162.0 | INCONCLUSIVE |
| strict | Falcon-512 | 3 | 100 | 60.2 | 59.7 | 60.3 | +39.7 | INCONCLUSIVE |

- native / ML-DSA-44: INCONCLUSIVE, fewer than 5 runs
- native / SLH-DSA-SHA2-128s: INCONCLUSIVE, fewer than 5 runs
- native / Falcon-512: INCONCLUSIVE, fewer than 5 runs
- strict / ML-DSA-44: INCONCLUSIVE, fewer than 5 runs
- strict / SLH-DSA-SHA2-128s: INCONCLUSIVE, fewer than 5 runs
- strict / Falcon-512: INCONCLUSIVE, fewer than 5 runs
