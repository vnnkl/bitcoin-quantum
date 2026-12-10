# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 121.1 | 121.0 | 121.3 | +28.7 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 899.7 | 862.0 | 960.4 | +139.6 | OK |
| native | Falcon-512 | 7 | 100 | 60.1 | 59.4 | 60.3 | +39.7 | OK |
| strict | ML-DSA-44 | 7 | 150 | 121.2 | 120.7 | 122.7 | +27.3 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 881.8 | 810.1 | 940.3 | +159.7 | OK |
| strict | Falcon-512 | 7 | 100 | 60.1 | 59.8 | 60.4 | +39.6 | OK |
