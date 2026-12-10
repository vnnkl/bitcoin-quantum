# pq-bench summary

Host: `x86_64-amd-epyc-7763-64-core-processor-linux-github-actions`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr), recomputed from the logged timings (each +/-0.005 us). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 7 | 150 | 122.6 | 122.3 | 122.8 | +27.2 | OK |
| native | SLH-DSA-SHA2-128s | 7 | 1100 | 704.3 | 683.8 | 777.5 | +322.5 | OK |
| native | Falcon-512 | 7 | 100 | 58.1 | 57.9 | 58.4 | +41.6 | OK |
| strict | ML-DSA-44 | 7 | 150 | 122.8 | 122.3 | 123.0 | +27.0 | OK |
| strict | SLH-DSA-SHA2-128s | 7 | 1100 | 730.9 | 699.1 | 755.1 | +344.9 | OK |
| strict | Falcon-512 | 7 | 100 | 57.9 | 57.9 | 58.5 | +41.5 | OK |
