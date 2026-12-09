# pq-bench summary

Host: `x86_64-amd-epyc-7763-64-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 122.7 | 122.6 | 122.9 | +27.1 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 731.2 | 700.6 | 755.7 | +344.3 | OK |
| native | Falcon-512 | 7 | 100 | 58.1 | 58.1 | 58.5 | +41.5 | OK |
| strict | ML-DSA-44 | 7 | 150 | 122.8 | 122.1 | 123.1 | +26.9 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 726.1 | 710.8 | 749.6 | +350.4 | OK |
| strict | Falcon-512 | 7 | 100 | 58.0 | 57.6 | 58.1 | +41.9 | OK |
