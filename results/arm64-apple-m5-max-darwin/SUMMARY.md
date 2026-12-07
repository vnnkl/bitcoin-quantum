# pq-bench summary

Host: `arm64-apple-m5-max-darwin`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr). Margin = assigned - max fair weight (negative means the assigned weight is too low).

| variant | scheme | runs | assigned | median | min | max | margin | verdict |
|---|---|---|---|---|---|---|---|---|
| native | ML-DSA-44 | 5 | 150 | 73 | 70 | 78 | +72 | OK |
| native | SLH-DSA-SHA2-128s | 5 | 1100 | 1003 | 934 | 1027 | +73 | OK |
| native | Falcon-512 | 5 | 100 | 63 | 60 | 64 | +36 | OK |
| strict | ML-DSA-44 | 5 | 150 | 105 | 98 | 106 | +44 | OK |
| strict | SLH-DSA-SHA2-128s | 5 | 1100 | 972 | 897 | 1003 | +97 | OK |
| strict | Falcon-512 | 5 | 100 | 82 | 69 | 83 | +17 | OK |
