#!/usr/bin/env bash
# Compare what `bedrock-data inspect` computes for a local BDS binary against the reference values in
# tests/reference/. Nothing is hard-coded in the tool: the values below come from the inspector.
#   usage: tests/validate-local-bds.sh [path-to-bedrock_server]   (default: ~/bds/bedrock_server)
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${1:-$HOME/bds/bedrock_server}"
REF=tests/reference/bds-1.26.66.1-linux.json
cargo build --release -q
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT
./target/release/bedrock-data --json inspect "$BIN" > "$OUT"
python3 - "$REF" "$OUT" <<'PY'
import json, sys
ref = json.load(open(sys.argv[1]))
got = json.load(open(sys.argv[2]))
inf = {i["key"]: i["value"] for i in got["inferences"]}
checks = [
  ("sha256",        got["file_sha256"],        ref["sha256"]),
  ("gnu build id",  got["build_id"],           ref["gnu_build_id"]),
  ("format",        got["format"],             ref["format"]),
  ("architecture",  got["architecture"],       ref["architecture"]),
  ("pie (inferred)",inf["pie"] == "true",      ref["pie"]),
  ("stripped (inferred)", inf["stripped"] == "true", ref["stripped"]),
]
bad = 0
for name, a, b in checks:
    ok = a == b
    bad += not ok
    print(f"[{'ok' if ok else 'FAIL'}] {name:<22} computed={a}  reference={b}")
sys.exit(1 if bad else 0)
PY
