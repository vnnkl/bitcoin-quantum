# pq-bench summary

Host: `x86_64-amd-epyc-7763-64-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 122.4 | 122.0 | 123.2 | +26.8 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 715.1 | 675.4 | 753.1 | +346.9 | OK |
| native | Falcon-512 | 7 | 100 | 57.9 | 57.4 | 58.0 | +42.0 | OK |
| strict | ML-DSA-44 | 7 | 150 | 122.6 | 121.5 | 123.3 | +26.7 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 709.4 | 687.2 | 766.4 | +333.6 | OK |
| strict | Falcon-512 | 7 | 100 | 57.8 | 56.9 | 60.5 | +39.5 | OK |
