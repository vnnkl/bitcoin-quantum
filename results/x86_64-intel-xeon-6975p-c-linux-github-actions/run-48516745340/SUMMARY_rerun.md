# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 121.0 | 120.7 | 121.7 | +28.3 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 906.6 | 849.2 | 945.5 | +154.5 | OK |
| native | Falcon-512 | 7 | 100 | 60.0 | 59.7 | 60.5 | +39.5 | OK |
| strict | ML-DSA-44 | 7 | 150 | 121.4 | 121.0 | 121.6 | +28.4 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 895.2 | 888.2 | 940.4 | +159.6 | OK |
| strict | Falcon-512 | 7 | 100 | 59.9 | 59.8 | 60.1 | +39.9 | OK |
