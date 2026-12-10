# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 121.3 | 121.1 | 121.4 | +28.6 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 897.3 | 869.9 | 935.6 | +164.4 | OK |
| native | Falcon-512 | 7 | 100 | 60.1 | 59.9 | 60.4 | +39.6 | OK |
| strict | ML-DSA-44 | 7 | 150 | 121.0 | 120.9 | 121.3 | +28.7 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 901.1 | 881.7 | 968.2 | +131.8 | OK |
| strict | Falcon-512 | 7 | 100 | 60.2 | 59.7 | 60.4 | +39.6 | OK |
