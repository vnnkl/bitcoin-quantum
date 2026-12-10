# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 120.9 | 120.5 | 121.6 | +28.4 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 895.7 | 849.9 | 924.2 | +175.8 | OK |
| native | Falcon-512 | 7 | 100 | 60.0 | 59.8 | 60.2 | +39.8 | OK |
| strict | ML-DSA-44 | 7 | 150 | 121.2 | 120.0 | 121.9 | +28.1 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 916.2 | 877.8 | 942.1 | +157.9 | OK |
| strict | Falcon-512 | 7 | 100 | 59.9 | 59.6 | 60.6 | +39.4 | OK |
