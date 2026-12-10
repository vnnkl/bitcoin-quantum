# pq-bench summary

Host: `x86_64-intel-xeon-platinum-8370c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 119.5 | 119.0 | 121.1 | +28.9 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 771.3 | 694.1 | 791.7 | +308.3 | OK |
| native | Falcon-512 | 7 | 100 | 56.0 | 55.9 | 56.7 | +43.3 | OK |
| strict | ML-DSA-44 | 7 | 150 | 119.5 | 118.6 | 119.6 | +30.4 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 750.8 | 731.0 | 807.3 | +292.7 | OK |
| strict | Falcon-512 | 7 | 100 | 55.9 | 55.6 | 56.2 | +43.8 | OK |
