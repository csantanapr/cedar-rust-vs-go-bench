#!/usr/bin/env bash
# EXPERIMENT, not a fix. Applies ablate.patch to a COPY of cedar-policy-core 4.15.0, builds
# four harness binaries (none = unpatched control, noloc, cond, both) and runs
# http_allow_P2_like on the base, p100 and p1000 scenarios, no schema.
# Your cargo registry is not modified. Output: results/ablate-<name>.tsv
#
#   ./ablate/ablate.sh                 build and run (each binary pinned to its own vCPU: CPU, CPU+1, ...)
#   SKIP_RUN=1 ./ablate/ablate.sh      build only
#   SEQUENTIAL=1 ./ablate/ablate.sh    run the four one after another on CPU
#   CPU=2 ./ablate/ablate.sh           first vCPU (default 2; pinning needs taskset)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
CPU=${CPU:-2}
W=build/ablate
mkdir -p "$W" results

# 1. harness copy that uses a local cedar-policy-core
mkdir -p "$W/rvg/src"
cp rust/src/main.rs "$W/rvg/src/main.rs"
cp rust/locks/Cargo.lock-4.15.0 "$W/rvg/Cargo.lock"
cat > "$W/rvg/Cargo.toml" <<'EOF'
[package]
name = "rvg"
version = "0.1.0"
edition = "2021"
[dependencies]
cedar-policy = "=4.15.0"
cedar-policy-core = { path = "../cedar-policy-core" }
serde_json = "1"
[features]
alloc_count = []
abl_noloc = ["cedar-policy-core/abl_noloc"]
abl_cond = ["cedar-policy-core/abl_cond"]
[patch.crates-io]
cedar-policy-core = { path = "../cedar-policy-core" }
[profile.release]
opt-level = 3
lto = true
codegen-units = 1
debug = 1
[workspace]
EOF

# 2. copy of the published cedar-policy-core 4.15.0 source, patched
if [ ! -d "$W/cedar-policy-core" ]; then
  mkdir -p "$W/fetch/src" && touch "$W/fetch/src/lib.rs"
  printf '[package]\nname = "fetch"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\ncedar-policy-core = "=4.15.0"\n[workspace]\n' > "$W/fetch/Cargo.toml"
  (cd "$W/fetch" && cargo fetch)
  SRC=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/cedar-policy-core-4.15.0 | head -1)
  cp -r "$SRC" "$W/cedar-policy-core"
  chmod -R u+w "$W/cedar-policy-core"
  (cd "$W/cedar-policy-core" && patch -p1 < "$ROOT/ablate/ablate.patch")
fi

# 3. four builds
for combo in "none:" "noloc:abl_noloc" "cond:abl_cond" "both:abl_noloc,abl_cond"; do
  n=${combo%%:*}; f=${combo#*:}
  echo "== build $n"
  if [ -n "$f" ]; then
    (cd "$W/rvg" && cargo build --release --features "$f" --target-dir ../target-$n)
  else
    (cd "$W/rvg" && cargo build --release --target-dir ../target-$n)
  fi
  cp "$W/target-$n/release/rvg" "build/bench-abl-$n"
done
[ "${SKIP_RUN:-0}" = 1 ] && exit 0

# 4. run
if command -v taskset >/dev/null 2>&1; then PIN="taskset -c"; else PIN="env"; fi
C="-runs 5 -target-ms 250 -samples 20000 -variants noschema_all -ver 4.15.0-abl -only http_allow_P2_like"
run_one() { # name cpu
  for s in base p100 p1000; do
    if [ "$PIN" = env ]; then build/bench-abl-$1 -data data/$s -scenario $s $C
    else $PIN "$2" build/bench-abl-$1 -data data/$s -scenario $s $C; fi
  done > results/ablate-$1.tsv
}
i=0
for n in none noloc cond both; do
  if [ "${SEQUENTIAL:-0}" = 1 ]; then run_one $n $CPU; else run_one $n $((CPU+i)) & fi
  i=$((i+1))
done
wait
echo "median ns/call, http_allow_P2_like, no schema"
printf '%-6s %8s %8s %8s\n' patch base p100 p1000
for n in none noloc cond both; do
  awk -F'\t' -v n=$n '$1=="RUST"{split($6,a,"="); v[$3]=a[2]} END{printf "%-6s %8s %8s %8s\n", n, v["base"], v["p100"], v["p1000"]}' results/ablate-$n.tsv
done
