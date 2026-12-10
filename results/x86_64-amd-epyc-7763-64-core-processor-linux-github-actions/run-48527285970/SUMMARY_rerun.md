# pq-bench summary

Host: `x86_64-amd-epyc-7763-64-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 122.6 | 122.2 | 123.0 | +27.0 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 713.4 | 690.7 | 726.2 | +373.8 | OK |
| native | Falcon-512 | 7 | 100 | 57.9 | 57.6 | 60.7 | +39.3 | OK |
| strict | ML-DSA-44 | 7 | 150 | 122.8 | 122.4 | 123.1 | +26.9 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 735.9 | 693.2 | 762.6 | +337.4 | OK |
| strict | Falcon-512 | 7 | 100 | 58.2 | 57.7 | 58.4 | +41.6 | OK |
