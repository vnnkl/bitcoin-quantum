# pq-bench summary

Host: `x86_64-intel-xeon-6975p-c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 121.3 | 120.8 | 122.6 | +27.4 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 910.4 | 851.4 | 986.3 | +113.7 | OK |
| native | Falcon-512 | 7 | 100 | 60.0 | 59.7 | 65.0 | +35.0 | OK |
| strict | ML-DSA-44 | 7 | 150 | 120.9 | 120.6 | 121.3 | +28.7 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 928.9 | 862.2 | 988.8 | +111.2 | OK |
| strict | Falcon-512 | 7 | 100 | 60.1 | 59.8 | 60.3 | +39.7 | OK |
