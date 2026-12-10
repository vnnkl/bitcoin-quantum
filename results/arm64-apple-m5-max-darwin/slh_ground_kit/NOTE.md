# Ground-signature kit on the M5 Max, macOS, 2026-12-10

`run1`, `run2`: `contrib/slh-ground-sigs/run.sh build/oqs-install-strict build/secp` with
`ROUNDS=7`, at commit `9c78817`. The timer measures BIP-340 two ways in one process: bare
verify (the prototype's metric, `fair_weight`) and x-only parse + verify (what a tapscript
CHECKSIG does, `checksig_weight`). Medians throughout.

Measured, ground_L2: fair weight 1162.0 and 1162.6 against bare verify (the earlier min-based
1155-1159 in `docs/FINDINGS-2026-12-07-arm64.md`), and 982.8 and 983.3 against parse + verify.
The latter gives 0.3732 units per SHA256 compression, which `p521.md` and `p521_rerun.md` now
use in place of 0.4399.

The host's 1-minute load was 6-7 (18 cores) with an unrelated build running; the per-round
ranges in `table.txt` stay within 0.4% of the median.
