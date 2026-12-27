#!/usr/bin/env python3
"""Build the patched dnstt pair and run the Phase 2 vs Phase 3 benchmark.

The benchmark itself lives in internal/bond/bench_test.go (skipped unless
RAGNAR_BOND_BENCH=1). This script builds the two binaries from the pinned
dnstt commit with each repo's own patch and runs it:

    python3 scripts/bond_bench.py [--mb 6] [--runs 2] [--only 'pattern']

It compares, on two simulated independent rate-limited resolvers
(each ~550 KB/s with 30 ms RTT plus jitter):
  * single resolver A / B (reference)
  * Phase 2: one dnstt-client with the pooled resolver list
  * Phase 3: one dnstt-client per resolver + internal/bond striping
measured single-flow and 4-flow, symmetric and asymmetric caps.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PANEL = ROOT.parent / "Ragnar-Panel"
DNSTT_COMMIT = "0c5c52a57d899c05428c116898941761a2ed83c2"


def run(cmd, **kw):
    print("+", " ".join(map(str, cmd)), flush=True)
    return subprocess.run([str(c) for c in cmd], check=True, **kw)


def build_pair(work: Path):
    sys.path.insert(0, str(ROOT / "scripts"))
    if not (PANEL / "core/slowdns-patch.py").exists():
        sys.exit("Ragnar-Panel checkout not found beside this repo (../Ragnar-Panel)")
    tree = work / "dnstt"
    run(["git", "clone", "-q", "https://www.bamsoftware.com/git/dnstt.git", tree])
    run(["git", "-C", tree, "checkout", "-q", "--detach", DNSTT_COMMIT])
    server = work / "server-tree"
    client = work / "client-tree"
    shutil.copytree(tree, server)
    shutil.copytree(tree, client)
    run([sys.executable, PANEL / "core/slowdns-patch.py", server])
    run([sys.executable, ROOT / "scripts/dnstt_patch.py", client])
    bins = work / "bin"
    bins.mkdir()
    env = {**os.environ, "CGO_ENABLED": "0", "GOPROXY": "https://proxy.golang.org,direct"}
    for tree_dir, name in ((server / "dnstt-server", "dnstt-server"), (client / "dnstt-client", "dnstt-client")):
        run(["go", "build", "-ldflags=-s -w", "-trimpath", "-o", bins / name, "."], cwd=tree_dir, env=env)
    return bins / "dnstt-server", bins / "dnstt-client"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mb", type=int, default=6, help="megabytes per flow")
    ap.add_argument("--runs", type=int, default=2, help="runs per scenario (best kept)")
    ap.add_argument("--only", default="", help="go test -run filter inside TestBondBenchmark")
    ap.add_argument("--keep", action="store_true", help="keep the built binaries in /tmp")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="ragnar-bond-bench-") as work:
        server, client = build_pair(Path(work))
        env = {**os.environ,
               "RAGNAR_BOND_BENCH": "1",
               "RAGNAR_DNSTT_CLIENT": str(client),
               "RAGNAR_DNSTT_SERVER": str(server),
               "RAGNAR_BENCH_MB": str(args.mb),
               "RAGNAR_BENCH_RUNS": str(args.runs)}
        pattern = "TestBondBenchmark$"
        if args.only:
            pattern = f"TestBondBenchmark/{args.only}"
        rc = subprocess.call(["go", "test", "-count=1", "-timeout", "60m", "-run", pattern,
                              "-v", "./internal/bond/"], cwd=ROOT, env=env)
        if rc == 0:
            print("\nAll benchmark scenarios passed.")
        else:
            sys.exit(rc)


if __name__ == "__main__":
    main()
