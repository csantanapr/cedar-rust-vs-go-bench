#!/usr/bin/env bash
# Build both harnesses, run N passes, print median and p99 tables.
#
#   ./run.sh                  3 passes, base + scaling scenarios
#   PASSES=1 ./run.sh         one pass
#   SCALING=0 ./run.sh        base scenario only
#   FULL=1 ./run.sh           every per-call variant of the harnesses (slow)
#   SKIP_BUILD=1 ./run.sh     reuse build/
#   CPU=3 ./run.sh            vCPU to pin to (default 2; skipped if taskset is missing)
#   RUST_VERSIONS="4.15.0"    cedar-policy versions to build and run (default: 4.15.0 4.11.0)
#
# Everything runs one after another on one pinned vCPU. Results: results/pass<N>-*.tsv
# and results/summary.md.
set -euo pipefail
cd "$(dirname "$0")"

PASSES=${PASSES:-3}
CPU=${CPU:-2}
SCALING=${SCALING:-1}
FULL=${FULL:-0}
RUST_VERSIONS=${RUST_VERSIONS:-"4.15.0 4.11.0"}
COMMON="-runs 5 -target-ms 250"

if command -v taskset >/dev/null 2>&1; then PIN="taskset -c $CPU"; else PIN=""; echo "taskset not found: running unpinned"; fi

# 1. inputs (the 100,000-entity scenario is generated, not committed)
if [ ! -f data/e100k/entities.json ]; then python3 scripts/gen_data.py; fi

# 2. build
if [ "${SKIP_BUILD:-0}" != 1 ]; then
  mkdir -p build
  echo "== build go harness"
  (cd go && go build -o ../build/bench-go .)
  for V in $RUST_VERSIONS; do
    echo "== build rust harness, cedar-policy $V"
    D=build/rust-$V
    mkdir -p "$D/src"
    cp rust/src/main.rs "$D/src/main.rs"
    sed "s/=4.15.0/=$V/" rust/Cargo.toml.in > "$D/Cargo.toml"
    cp "rust/locks/Cargo.lock-$V" "$D/Cargo.lock"
    (cd "$D" && cargo build --release --locked --target-dir ../target-$V)
    cp "build/target-$V/release/rvg" "build/bench-rust-$V"
  done
fi

# 3. variants
if [ "$FULL" = 1 ]; then
  GO_BASE=authorize,authorize_decode,req_per_call_struct,req_per_call_json,entities_json_per_call
  RS_BASE=schema_all,noschema_all,ents_schema_req_none,ents_none_req_schema,decode,req_per_call_parse,req_per_call_struct,req_per_call_schema,authorizer_per_call,ents_per_call
  GO_SCALE=authorize,req_per_call_struct
  RS_SCALE=schema_all,noschema_all,req_per_call_struct
else
  GO_BASE=authorize
  RS_BASE=schema_all,noschema_all
  GO_SCALE=authorize
  RS_SCALE=schema_all,noschema_all
fi
SCENARIOS="e1k e100k p100 p1000 p100e1k"
[ "$SCALING" = 1 ] || SCENARIOS=""

# 4. passes
rm -f results/pass*.tsv
mkdir -p results
for P in $(seq 1 "$PASSES"); do
  echo "== pass $P of $PASSES"
  $PIN build/bench-go -data data/base -scenario base -variants $GO_BASE $COMMON -samples 50000 > results/pass$P-go.tsv
  for V in $RUST_VERSIONS; do
    $PIN build/bench-rust-$V -data data/base -scenario base -ver $V -variants $RS_BASE $COMMON -samples 50000 > results/pass$P-rust-$V.tsv
  done
  for S in $SCENARIOS; do
    # fewer timed samples here: one call at 1000 policies takes about 0.8 ms
    $PIN build/bench-go -data data/$S -scenario $S -variants $GO_SCALE $COMMON -samples 5000 >> results/pass$P-go.tsv
    for V in $RUST_VERSIONS; do
      $PIN build/bench-rust-$V -data data/$S -scenario $S -ver $V -variants $RS_SCALE $COMMON -samples 5000 >> results/pass$P-rust-$V.tsv
    done
  done
done

# 5. tables
python3 scripts/summarize.py $(seq 1 "$PASSES") | tee results/summary.md
