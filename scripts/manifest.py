#!/usr/bin/env python3
"""Build manifest: what was built, from which inputs, with which artifact hashes.

build_deps.sh calls the subcommands below; bench_verify.py imports load() and verify_binaries().
Artifact paths are stored relative to the manifest's directory (the build dir).
"""
import argparse
import hashlib
import json
import os
import re
import sys

SCHEMA = 1
MANIFEST_NAME = "manifest.json"
REQUIRED_SOURCES = ("liboqs", "bitcoin", "bitcoin-pq-softfork")


class ManifestError(Exception):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _empty():
    return {"schema": SCHEMA, "sources": {}, "compiler": None, "liboqs_version": None, "artifacts": {}}


def read_raw(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise ManifestError(f"cannot read manifest {path}: {e}")
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ManifestError(f"{path}: unsupported manifest schema")
    return data


def load(path):
    """Read a manifest and check it has everything the runner relies on."""
    data = read_raw(path)
    for name in REQUIRED_SOURCES:
        src = data.get("sources", {}).get(name)
        if not isinstance(src, dict) or not src.get("commit") or src.get("clean") is not True:
            raise ManifestError(f"{path}: source {name!r} missing, unpinned or not clean")
    if not data.get("compiler") or not data.get("liboqs_version"):
        raise ManifestError(f"{path}: compiler or liboqs_version missing")
    return data


def verify_binaries(data, build_dir, variants):
    """Return {variant: path} after checking every bench binary against its recorded sha256."""
    paths = {}
    for variant in variants:
        entry = data.get("artifacts", {}).get(f"bench-{variant}")
        if not entry:
            raise ManifestError(f"manifest has no bench-{variant} entry; run scripts/build_deps.sh")
        path = os.path.join(build_dir, entry["path"])
        if not os.access(path, os.X_OK):
            raise ManifestError(f"missing {path}; run scripts/build_deps.sh")
        actual = sha256_file(path)
        if actual != entry["sha256"]:
            raise ManifestError(f"{path} sha256 {actual} != manifest {entry['sha256']}; rerun scripts/build_deps.sh")
        paths[variant] = path
    return paths


CACHE_KEY = re.compile(r"^(SECP256K1_[A-Z0-9_]+|CMAKE_C_VISIBILITY_PRESET|CMAKE_POSITION_INDEPENDENT_CODE"
                       r"|CMAKE_INSTALL_LIBDIR|CMAKE_BUILD_TYPE|BUILD_SHARED_LIBS)$")


def effective_flags(cache_path):
    """The settings a configured cmake build tree actually holds, read from its CMakeCache.txt."""
    flags = {}
    try:
        with open(cache_path, encoding="utf-8") as f:
            for line in f:
                m = re.match(r"^([A-Za-z0-9_]+)(?::[A-Z]+)?=(.*)$", line.rstrip("\n"))
                if m and CACHE_KEY.match(m[1]):
                    flags[m[1]] = m[2]
    except OSError as e:
        raise ManifestError(f"cannot read cmake cache {cache_path}: {e}")
    if not flags:
        raise ManifestError(f"{cache_path} holds none of the expected settings")
    return flags


def _read_or_new(path):
    try:
        return read_raw(path)
    except ManifestError:
        return _empty()  # absent or corrupt: nothing in it can be trusted


def _save(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def is_fresh(path, key, artifact, inputs):
    """True if the manifest holds this artifact built from exactly these inputs and the file still matches."""
    try:
        entry = read_raw(path).get("artifacts", {}).get(key)
    except ManifestError:
        return False
    full = os.path.join(os.path.dirname(os.path.abspath(path)), artifact)
    return bool(entry) and entry.get("inputs") == inputs and entry.get("path") == artifact \
        and os.path.isfile(full) and sha256_file(full) == entry.get("sha256")


def record(path, key, artifact, inputs):
    data = _read_or_new(path)
    full = os.path.join(os.path.dirname(os.path.abspath(path)), artifact)
    data["artifacts"][key] = {"path": artifact, "sha256": sha256_file(full), "inputs": inputs}
    _save(path, data)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("source"); p.add_argument("manifest"); p.add_argument("name"); p.add_argument("url"); p.add_argument("commit")
    p = sub.add_parser("set"); p.add_argument("manifest"); p.add_argument("field", choices=["compiler", "liboqs_version"]); p.add_argument("value")
    p = sub.add_parser("secp-flags"); p.add_argument("manifest"); p.add_argument("cmake_cache")
    p = sub.add_parser("sha256"); p.add_argument("file")
    for name in ("fresh", "record"):
        p = sub.add_parser(name)
        p.add_argument("manifest"); p.add_argument("key"); p.add_argument("artifact")
        p.add_argument("inputs", nargs="*", help="after --")
    args = ap.parse_args(argv[1:])
    if args.cmd == "sha256":
        print(sha256_file(args.file))
        return 0
    if args.cmd == "fresh":
        return 0 if is_fresh(args.manifest, args.key, args.artifact, args.inputs) else 1
    data = _read_or_new(args.manifest)
    if args.cmd == "secp-flags":
        try:
            data["secp_flags"] = effective_flags(args.cmake_cache)
        except ManifestError as e:
            raise SystemExit(str(e))
        _save(args.manifest, data)
    elif args.cmd == "source":
        data["sources"][args.name] = {"url": args.url, "commit": args.commit, "clean": True}
        _save(args.manifest, data)
    elif args.cmd == "set":
        data[args.field] = args.value
        _save(args.manifest, data)
    else:
        record(args.manifest, args.key, args.artifact, args.inputs)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
