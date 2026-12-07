Model: one layer mean 267.12, sd 30.25; E[max of 512] 351.6; total mean 2193.9, sd 80.0, max 3894.

## Random signatures

2000 signatures, fresh key each. Timing: k=31 per signature, load [11.83, 8.8, 11.09] before, [10.24, 8.63, 10.98] after.

| | mean | sd | min | max |
|---|---|---|---|---|
| compressions, measured | 2,194.8 | 81.3 | 1929 | 2454 |
| compressions, exact model | 2,193.9 | 80.0 | 639 | 3894 |
| one layer's chain steps, measured | 267.3 | 30.3 | 165 | 375 |
| one layer's chain steps, model | 267.1 | 30.2 | 45 | 510 |

Verify time against exact compressions (min of k):

| fit | n | intercept | slope | residual sd | max abs residual |
|---|---|---|---|---|---|
| verify_us, records whose Schnorr min is within 2% of the median | 1879 | 5.60 us | 102.90 ns/compression | 0.56 us | 10.33 us |
| verify_us / schnorr_us, all records | 2000 | 0.483 | 8.5743 per 1000 | 0.043 | 0.915 |

Per-record fair weight (50 x slh_min / schnorr_min): median 964.1, range 849.8..1,079.6. Schnorr min median 11.989 us.

From the ratio fit: fair weight 964.7 at the mean count, 1,693.6 at the theoretical maximum (3894); weight 1100 is reached at 2,509 compressions. P(random signature above that) = 6.15e-05 (model).

## Grinding

L = top hypertree layers fixed (greedy, most expensive of 512 subtrees each). Cost = core-seconds on this machine, counted from each process's own timers (roots + R search + signing every candidate).

| strategy | candidates | core-s | best compressions | model E[best] | fair weight at best (fit) |
|---|---|---|---|---|---|
| L=0 | 100 | 30 | 2439 | 2,399.8 | 1,069.8 |
| L=0 | 1,000 | 304 | 2439 | 2,459.4 | 1,069.8 |
| L=0 | 10,000 | 3,102 | 2514 | 2,507.1 | 1,101.9 |
| L=0 | 12,000 | 3,727 | 2514 | 2,510.5 | 1,101.9 |
| L=1 | 100 | 47 | 2499 | 2,477.5 | 1,095.5 |
| L=1 | 1,000 | 322 | 2499 | 2,532.1 | 1,095.5 |
| L=1 | 10,000 | 3,065 | 2604 | 2,575.5 | 1,140.5 |
| L=1 | 12,000 | 3,673 | 2604 | 2,578.6 | 1,140.5 |
| L=2 | 100 | 74 | 2514 | 2,553.8 | 1,101.9 |
| L=2 | 1,000 | 481 | 2634 | 2,602.9 | 1,153.4 |
| L=2 | 10,000 | 4,510 | 2634 | 2,641.3 | 1,153.4 |
| L=2 | 12,000 | 5,403 | 2634 | 2,644.0 | 1,153.4 |
| L=3 | 100 | 6,770 | 2604 | 2,613.2 | 1,140.5 |
| L=3 | 120 | 8,407 | 2604 | 2,617.1 | 1,140.5 |

## Attacker frontier (inferred)

Expected best compressions after H signed candidates, greedy L. Measured inputs: 536 ns per R try (L=3 run, portable C SHA-256, under load), 0.309 s per signature (median, L=0 run), 15.8 s of roots per layer. Top-layer chain steps of this key, exact: [360, 360, 345, 345, 345, 345]. Lower layers: model. Cost = L x roots + H x (2^(9L) tries + one signature), in core-hours.

| L | H | core-hours | E[best compressions] | fair weight (fit) |
|---|---|---|---|---|
| 0 | 1 | 8.58e-05 | 2,193.9 | 964.7 |
| 0 | 1,000 | 0.0858 | 2,459.4 | 1,078.5 |
| 0 | 10,000 | 0.858 | 2,507.1 | 1,099.0 |
| 0 | 100,000 | 8.58 | 2,547.0 | 1,116.1 |
| 0 | 1,000,000 | 85.8 | 2,581.3 | 1,130.8 |
| 1 | 1 | 0.00447 | 2,286.7 | 1,004.5 |
| 1 | 1,000 | 0.0903 | 2,532.1 | 1,109.7 |
| 1 | 10,000 | 0.863 | 2,575.5 | 1,128.3 |
| 1 | 100,000 | 8.59 | 2,611.4 | 1,143.7 |
| 1 | 1,000,000 | 85.9 | 2,642.2 | 1,156.9 |
| 2 | 1 | 0.0089 | 2,379.6 | 1,044.3 |
| 2 | 1,000 | 0.134 | 2,602.9 | 1,140.1 |
| 2 | 10,000 | 1.26 | 2,641.3 | 1,156.5 |
| 2 | 100,000 | 12.5 | 2,672.8 | 1,170.0 |
| 2 | 1,000,000 | 125 | 2,700.0 | 1,181.7 |
| 3 | 1 | 0.0332 | 2,457.5 | 1,077.7 |
| 3 | 1,000 | 20.1 | 2,656.0 | 1,162.8 |
| 3 | 10,000 | 201 | 2,688.6 | 1,176.8 |
| 3 | 100,000 | 2.01e+03 | 2,715.6 | 1,188.3 |
| 3 | 1,000,000 | 2.01e+04 | 2,739.1 | 1,198.4 |
| 4 | 1 | 10.3 | 2,535.4 | 1,111.1 |
| 5 | 1 | 5.24e+03 | 2,613.2 | 1,144.5 |
| 6 | 1 | 2.68e+06 | 2,691.1 | 1,177.9 |

## Selected signatures, timed

slh_time, 5 serial runs, k=1001 each; load before each run: 10.85, 10.85, 10.85, 10.22, 10.22. Per run: SLH min, Schnorr min. Median [min..max] over runs.

| signature | compressions | verify min us | Schnorr min us | fair weight | fit predicts |
|---|---|---|---|---|---|
| random | 2199 | 231.46 [231.00..231.71] | 11.969 | 968.0 [965.0..972.4] | 966.9 |
| ground_L0 | 2514 | 263.75 [263.62..263.96] | 11.943 | 1103.7 [1102.2..1105.2] | 1,101.9 |
| ground_L1 | 2604 | 273.25 [273.25..273.25] | 11.953 | 1143.0 [1141.0..1144.5] | 1,140.5 |
| ground_L2 | 2634 | 276.25 [276.08..276.33] | 11.963 | 1154.6 [1154.3..1154.9] | 1,153.4 |
| ground_L3 | 2604 | 273.00 [272.75..273.08] | 11.963 | 1141.1 [1139.4..1142.8] | 1,140.5 |

## Block level (VerifyScript, ConnectBlock checker, no cache hits)

5 process runs x rounds; per round the input's min of reps. Block = 4,000,000 / witness bytes x input time (every byte counted as witness, as in p2mr_pq_worstcase_bench).

| case | SLH checks | Schnorr checks | witness | budget left | input ms, median [min..max] | 4 MWU block s, median | vs Taproot |
|---|---|---|---|---|---|---|---|
| A ground_L2_2634 | 12 | 0 | 94,755 | 81605 | 3.355 [3.350..3.362] | 0.142 | -87.8% |
| A random_2199 | 12 | 0 | 94,755 | 81605 | 2.816 [2.810..2.829] | 0.119 | -89.7% |
| C ground_L2_2664 | 12 | 1702 | 98,267 | 17 | 28.006 [27.767..28.204] | 1.140 | -1.4% |
| C random_2214 | 12 | 1702 | 98,267 | 17 | 27.421 [27.177..27.586] | 1.116 | -3.5% |
| T taproot | 0 | 2000 | 99,950 | 0 | 28.902 [28.797..29.477] | 1.157 | +0.0% |

In-script Schnorr check (Taproot leaf): 14.45 us. In-node fair weight of each A case = 50 x (input ms / 12) / Schnorr check: ground_L2_2634 967, random_2199 812

Inferred from the two A cases: 103.3 ns per compression inside VerifyScript. An SLH-DSA check costs more than 22 in-script Schnorr checks above 3,005 compressions. Leaf C with 3894-compression signatures: 29.50 ms per input, 1.201 s per block, +3.8% vs Taproot.

