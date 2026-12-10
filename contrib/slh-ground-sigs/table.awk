# Per record, median over rounds of each round's medians:
# - fair_weight = 50 * slh / schnorr, Schnorr as a bare secp256k1_schnorrsig_verify: the
#   prototype's own metric (tools/pq_verify_bench.cpp), compared with its weight of 1100;
# - checksig_weight = 50 * slh / checksig, Schnorr as x-only parse + verify, what a tapscript
#   CHECKSIG costs and what scripts/bench_p521.py and scripts/bench_iso.py divide by.
# usage: awk -F, -v weight=1100 -f table.awk sigs.csv round1.csv [round2.csv ...]
function sortv(a, m,   i, j, t) {
  for (i = 2; i <= m; i++) { t = a[i]; for (j = i - 1; j >= 1 && a[j] > t; j--) a[j + 1] = a[j]; a[j + 1] = t }
}
function med(a, m) { sortv(a, m); return m % 2 ? a[(m + 1) / 2] : (a[m / 2] + a[m / 2 + 1]) / 2 }
function col(id, c, m,   r, a) { for (r = 1; r <= m; r++) a[r] = v[id, r, c]; return med(a, m) }
function rng(id, m,   r, a) { for (r = 1; r <= m; r++) a[r] = v[id, r, 3]; sortv(a, m); return sprintf("[%.1f..%.1f]", a[1], a[m]) }
FNR == 1 { next }
FILENAME ~ /sigs\.csv$/ { label[$1] = $2; comp[$1] = $7; ids[++n] = $1; next }
{
  r = ++cnt[$1]
  if ($2 != 1) bad[$1] = 1
  v[$1, r, 1] = $4; v[$1, r, 2] = $6; v[$1, r, 3] = 50 * $4 / $6
  v[$1, r, 4] = $8; v[$1, r, 5] = 50 * $4 / $8
}
END {
  printf "%-3s %-10s %12s %10s %11s %11s %-17s %8s %11s %15s  %s\n", "id", "label", "compressions",
    "verify_us", "schnorr_us", "fair_weight", "[min..max]", "vs_" weight, "checksig_us", "checksig_weight", "ok"
  for (k = 1; k <= n; k++) {
    id = ids[k]; m = cnt[id]
    if (!m) { printf "%-3s %-10s missing from the timer output\n", id, label[id]; fail = 1; continue }
    fw[id] = col(id, 3, m)
    printf "%-3s %-10s %12s %10.2f %11.4f %11.1f %-17s %+7.1f%% %11.4f %15.1f  %s\n", id, label[id], comp[id],
      col(id, 1, m), col(id, 2, m), fw[id], rng(id, m), 100 * (fw[id] / weight - 1),
      col(id, 4, m), col(id, 5, m), bad[id] ? "NO" : "1"
    if (bad[id]) fail = 1
    if (k > 1 && (top == "" || comp[id] + 0 > comp[top] + 0)) top = id
  }
  if (top != "") printf "\n%s / %s fair weight: %.3f\n", label[top], label[ids[1]], fw[top] / fw[ids[1]]
  if (fail) { print "FAIL: a signature did not verify or is missing; see the round*.csv files"; exit 1 }
}
