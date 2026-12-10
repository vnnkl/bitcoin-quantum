# pq-bench summary

Host: `x86_64-intel-xeon-platinum-8370c-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 119.3 | 119.0 | 119.6 | +30.4 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 759.9 | 720.4 | 818.3 | +281.7 | OK |
| native | Falcon-512 | 7 | 100 | 56.0 | 55.9 | 56.1 | +43.9 | OK |
| strict | ML-DSA-44 | 7 | 150 | 119.4 | 117.2 | 119.6 | +30.4 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 749.2 | 729.8 | 803.9 | +296.1 | OK |
| strict | Falcon-512 | 7 | 100 | 56.0 | 54.9 | 56.1 | +43.9 | OK |
