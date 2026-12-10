# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 121.2 | 120.4 | 121.5 | +28.5 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 906.3 | 868.0 | 956.5 | +143.5 | OK |
| native | Falcon-512 | 7 | 100 | 60.0 | 59.7 | 60.1 | +39.9 | OK |
| strict | ML-DSA-44 | 7 | 150 | 121.1 | 120.5 | 121.5 | +28.5 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 890.4 | 865.6 | 959.5 | +140.5 | OK |
| strict | Falcon-512 | 7 | 100 | 60.0 | 59.9 | 60.2 | +39.8 | OK |
