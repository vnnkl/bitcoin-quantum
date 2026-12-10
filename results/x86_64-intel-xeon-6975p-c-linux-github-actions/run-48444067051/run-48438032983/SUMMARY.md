# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 121.1 | 120.9 | 121.4 | +28.6 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 926.3 | 911.6 | 965.8 | +134.2 | OK |
| native | Falcon-512 | 7 | 100 | 60.0 | 59.9 | 60.2 | +39.8 | OK |
| strict | ML-DSA-44 | 7 | 150 | 120.9 | 120.1 | 121.8 | +28.2 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 935.3 | 879.3 | 954.5 | +145.5 | OK |
| strict | Falcon-512 | 7 | 100 | 60.0 | 59.5 | 60.2 | +39.8 | OK |
