# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 121.4 | 120.9 | 121.5 | +28.5 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 926.5 | 862.9 | 957.6 | +142.4 | OK |
| native | Falcon-512 | 7 | 100 | 60.1 | 59.6 | 60.4 | +39.6 | OK |
| strict | ML-DSA-44 | 7 | 150 | 121.1 | 120.4 | 121.5 | +28.5 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 893.9 | 865.4 | 935.6 | +164.4 | OK |
| strict | Falcon-512 | 7 | 100 | 60.1 | 59.8 | 60.4 | +39.6 | OK |
