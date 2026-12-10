# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 3 | 150 | 121.1 | 121.1 | 122.0 | +28.0 | INCONCLUSIVE |
| native | SLH-DSA-SHA2-128s | 3 | 1100 | 920.7 | 889.8 | 943.8 | +156.2 | INCONCLUSIVE |
| native | Falcon-512 | 3 | 100 | 60.3 | 60.2 | 60.5 | +39.5 | INCONCLUSIVE |
| strict | ML-DSA-44 | 3 | 150 | 121.5 | 120.8 | 121.9 | +28.1 | INCONCLUSIVE |
| strict | SLH-DSA-SHA2-128s | 3 | 1100 | 911.3 | 885.7 | 950.2 | +149.8 | INCONCLUSIVE |
| strict | Falcon-512 | 3 | 100 | 60.1 | 60.1 | 60.1 | +39.9 | INCONCLUSIVE |

- native / ML-DSA-44: INCONCLUSIVE, fewer than 5 runs
- native / SLH-DSA-SHA2-128s: INCONCLUSIVE, fewer than 5 runs
- native / Falcon-512: INCONCLUSIVE, fewer than 5 runs
- strict / ML-DSA-44: INCONCLUSIVE, fewer than 5 runs
- strict / SLH-DSA-SHA2-128s: INCONCLUSIVE, fewer than 5 runs
- strict / Falcon-512: INCONCLUSIVE, fewer than 5 runs
