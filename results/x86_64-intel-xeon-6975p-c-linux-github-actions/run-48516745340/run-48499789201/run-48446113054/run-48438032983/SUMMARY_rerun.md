# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 121.1 | 120.3 | 121.3 | +28.7 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 892.6 | 866.0 | 957.2 | +142.8 | OK |
| native | Falcon-512 | 7 | 100 | 59.9 | 59.8 | 60.2 | +39.8 | OK |
| strict | ML-DSA-44 | 7 | 150 | 121.1 | 121.0 | 121.6 | +28.4 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 894.5 | 869.5 | 919.6 | +180.4 | OK |
| strict | Falcon-512 | 7 | 100 | 60.1 | 60.0 | 60.2 | +39.8 | OK |
