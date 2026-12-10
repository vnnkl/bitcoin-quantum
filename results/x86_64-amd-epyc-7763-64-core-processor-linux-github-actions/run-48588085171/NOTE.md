# Run 48588085171: the extended P-521 verifier test on an EPYC 7763

[GitHub Actions run 48588085171](https://github.com/vnnkl/bitcoin-quantum/actions/runs/48588085171),
commit `4f030e4`, AMD EPYC 7763, GCC 13.3, started with `runs=1 benches=pq`. It was started to
check that the results artifact no longer carries earlier runs (it does not), and it landed on a
second CPU. Only the test outputs, the runner description and the one-run P-521 table are kept here.

- `test_p521_fast-x86.txt` and `test_p521_fast.txt`: both builds pass with the same counts as on the
  Xeon 6975P-C in run 48584515506.
- `test_p384_fast.txt`: unchanged test, passes.
- `p521.md`: one run per implementation, so not a measurement to quote. `fast-x86` comes to 230.1
  and `fast-portable` to 290.3, as in the 7-run sets of run 48527285970.
