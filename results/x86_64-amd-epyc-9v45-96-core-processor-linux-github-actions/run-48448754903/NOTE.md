# Run 48448754903, AMD EPYC 9V45

The files are the `results` artifact of
[Actions run 48448754903](https://github.com/vnnkl/bitcoin-quantum/actions/runs/48448754903) at commit
`f91dcc9`, with one edit: `p521_manifest.json` listed the secp384k1 build's
`-DCMAKE_INSTALL_PREFIX=<runner checkout>/build/p521/secp384k1` among its inputs, an absolute path
on the runner. That one line is removed here, so `manifest_sha256` in the `p384`, `p521` and
`secp384k1` JSONL files is the hash of the artifact's original manifest, not of this copy.
`scripts/build_p521.sh` no longer records the prefix.
