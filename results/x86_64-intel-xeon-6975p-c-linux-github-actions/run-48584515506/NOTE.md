# Run 48584515506: the extended P-521 verifier test on real hardware

[GitHub Actions run 48584515506](https://github.com/vnnkl/bitcoin-quantum/actions/runs/48584515506),
commit `4cf0d6c`, Intel Xeon 6975P-C, GCC 13.3. Started with `runs=1 benches=pq` to run the
differential tests after the equal-y cases and the x86 kernel checks were added. Only the test
outputs, the runner description and the one-run P-521 table are kept here.

- `test_p521_fast-x86.txt`: the `fast-x86` build passes, with the same counts as under emulation:
  80,563 kernel checks, the carry branch taken 2,549 / 2,436 / 277 times in multiply / square /
  repeated square and 3,024 times in `fe64_reduce_weak`, the second wrap 270 / 233 / 2 / 336 times,
  and equal-y additions 800 / 626 (plain) and 800 / 134 (fused) in rejected / valid cases.
- `test_p521_fast.txt`: the portable build passes with the same equal-y counts.
- `test_p384_fast.txt`: unchanged test, passes.
- `p521.md`: one run per implementation, so not a measurement to quote. `fast-x86` comes to 234.8
  and `fast-portable` to 253.6, as in the 7-run sets of run 48516745340.
