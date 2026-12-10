# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 121.1 | 120.7 | 121.2 | +28.8 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 906.5 | 899.9 | 942.3 | +157.7 | OK |
| native | Falcon-512 | 7 | 100 | 60.1 | 59.7 | 60.1 | +39.9 | OK |
| strict | ML-DSA-44 | 7 | 150 | 121.1 | 120.9 | 121.3 | +28.7 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 900.6 | 887.6 | 961.9 | +138.1 | OK |
| strict | Falcon-512 | 7 | 100 | 60.0 | 59.9 | 60.2 | +39.8 | OK |
