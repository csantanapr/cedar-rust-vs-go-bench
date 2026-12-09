# cedar-rust-vs-go-bench

A side-by-side benchmark of authorization calls in the Rust `cedar-policy` crate and in
[cedar-go](https://github.com/cedar-policy/cedar-go), using the same policy file, the same
entities file and the same request files for both.

It was written to check one question: is the Rust engine slower than cedar-go because Rust
validates with a schema and Go does not?

## Short answer

Measured on one 8-vCPU shared VM (AMD EPYC), one pinned vCPU, release builds, request built once:

| engine | 6 policies, 6 entities, `http_allow_P2_like` |
|---|---|
| cedar-go v1.9.4 | 1.4 us per decision |
| Rust cedar-policy 4.15.0, schema on entities and request | 7.3 us |
| Rust cedar-policy 4.15.0, no schema anywhere | 7.3 us |
| Rust cedar-policy 4.11.0, no schema | 8.4 us |

The schema hypothesis is not supported by these numbers. `Authorizer::is_authorized` does not read
the schema, and the Rust time is the same with and without one (7325 ns and 7330 ns in the run
logged in `logs/`). A schema only costs time when it is used on every call, for example when the
request or context is built with schema validation per call (about 20 us per call in 4.15.0,
measured with the `req_per_call_schema` variant under `FULL=1`: 20,493 ns for `http_allow_P2_like` in `logs/run-full-base.log`).

The gap is about 5x and does not shrink with scale: cost grows linearly with the number of policies
in both engines (1000 policies: cedar-go about 164 us, Rust 4.15.0 about 840 us) and does not depend
on the number of entities (6, 1,000 and 100,000 entities all within about 2% for Rust 4.15.0 and
within about 30% for cedar-go (1.4 to 1.8 us)).

With deeply nested groups the result reverses. A membership check through a chain of 21 groups
(`deep_allow_P1_actor_depth21`, 1,000 entities):

| engine | ns per call |
|---|---|
| Rust cedar-policy 4.15.0 | 7,222 |
| Rust cedar-policy 4.11.0 | 8,116 |
| cedar-go v1.9.4 | 24,946 |

Rust precomputes ancestors when entities are loaded, and cedar-go walks parents on each `in`. The
cost of building those ancestor sets while loading entities was not measured.

## What it measures

- Mean ns per `is_authorized` / `Authorize` call, with the request, the policy set and the
  entities built once outside the timed loop. Each run is about 250 ms of calls after a warm-up of
  half a run. The harness reports the median of 5 runs, and the median of those across passes.
- p50 and p99 of 50,000 individually timed calls (5,000 in the scaling scenarios). These include the
  clock read (about 47 ns in Go, about 25 ns in Rust).
- Both harnesses exit if a decision differs from the expected one in `requests.json`.
- With `FULL=1`, variants that rebuild parts per call (request from values, request and context
  parsed from JSON, entities re-parsed, a new `Authorizer` per call, reading the response reasons
  and errors), and allocations per call for Go.

## What it does not measure

- Time to load or parse entities and policies, other than the "re-parsed every call" variants.
  The cost of building ancestor sets for 100,000 entities in Rust is not measured.
- Memory use. Allocations per call are only reported for Go. A counting allocator is in
  `rust/src/main.rs` (`--features alloc_count`) but `run.sh` does not build it.
- Other cedar-go versions, other Rust crate features than the defaults, other CPUs, more than one
  thread, policy templates, extension types, `is_authorized_partial`, the Cedar CLI.
- Frequency scaling: the VM used gives no control of CPU frequency.

## Prerequisites

- Linux, bash, python3, `taskset` (optional, from util-linux; without it the runs are not pinned).
- Rust toolchain (tested with rustc/cargo 1.98.1) and network access to crates.io on first build.
- Go 1.26 or newer (tested with 1.27.3) and network access to the Go module proxy or to GitHub
  (modules: cedar-go v1.9.4 and its two indirect dependencies, locked in `go/go.sum`).
- About 1.5 GB of disk for the build directories (about 3 GB with `ablate/ablate.sh`), about 15 MB for the generated 100,000-entity data.

## Versions

| component | version |
|---|---|
| cedar-go | v1.9.4 (`go/go.mod`) |
| cedar-policy | 4.15.0 and 4.11.0, pinned with `=` and with committed lock files in `rust/locks/` |
| Rust | 1.98.1, release profile with `lto = true`, `codegen-units = 1` |
| Go | 1.27.3, `GOMAXPROCS=1` set by the pinned CPU |

## Run it

```bash
git clone https://github.com/csantanapr/cedar-rust-vs-go-bench
cd cedar-rust-vs-go-bench
./run.sh
```

`run.sh` generates the 100,000-entity input if needed, builds the Go harness and the Rust
harness for both cedar-policy versions (about 6 minutes for both Rust versions, cold), pins everything to vCPU 2,
runs 3 passes one after another, and prints tables: base scenario mean ns for every request,
median / min / max / p50 / p99 for `http_allow_P2_like`, scaling, and depth-21 membership. The tables are also
written to `results/summary.md`, raw rows to `results/pass<N>-*.tsv`.

Options (environment variables):

| variable | default | meaning |
|---|---|---|
| `PASSES` | 3 | number of passes |
| `CPU` | 2 | vCPU to pin to (needs `taskset`) |
| `SCALING` | 1 | `0` runs the base scenario only |
| `FULL` | 0 | `1` runs every per-call variant (slow) |
| `RUST_VERSIONS` | `4.15.0 4.11.0` | cedar-policy versions to build and run |
| `SKIP_BUILD` | 0 | `1` reuses `build/` |

Schema on and off for Rust are the two variants `schema_all` (schema on entities and request) and
`noschema_all` (no schema anywhere). Both are in the default run. `FULL=1` adds schema on entities
only (`ents_schema_req_none`), schema on the request only (`ents_none_req_schema`) and per-call
schema use. cedar-go has no schema step in this path.

One cell by hand, after `./run.sh`:

```bash
taskset -c 2 build/bench-go -data data/base -scenario base -variants authorize -only http_allow_P2_like
taskset -c 2 build/bench-rust-4.15.0 -data data/base -scenario base -ver 4.15.0 \
  -variants noschema_all,schema_all -only http_allow_P2_like
```

### Network note

If the default Go module proxy is not reachable from your network, set
`GOPROXY=direct GOSUMDB=off` for the build. The runs in `logs/` used
`GOTOOLCHAIN=local GOPROXY=direct GOSUMDB=off`.

## Inputs

`inputs/` holds the three source files: `policies.cedar` (6 policies, `P1` to `P6`),
`entities.json` and `substrate.cedarschema`. `scripts/gen_data.py` writes `data/<scenario>/`
(`policies.cedar`, `entities.json`, `requests.json`) and is deterministic: regenerating gives the same
files. Everything except `data/e100k/` is committed.

| scenario | policies | entities |
|---|---|---|
| base | 6 | 6 |
| e1k, e100k | 6 | 1,000 / 100,000: a chain of 20 nested groups under `team-a`, filler actors spread over it |
| p100, p1000 | 100 / 1,000: extra policies that never match, half use `principal in team-a` | 6 |
| p100e1k | 100 | 1,000 |

The schema differs from `inputs/substrate.cedarschema` by one line, `entity Atespace in [Atespace];`,
so the nested chain is schema-valid.

Requests: `http_allow_P1_GET`, `http_allow_P2_like` (a `like` pattern), `http_deny_DELETE` (no
permit), `cred_allow_P3`, `cred_deny_forbid_P4` (forbid wins), `member_allow_P6_user_in_group`
(`principal in`, `resource in`, `action in [..]`). Scenarios with nesting add
`deep_allow_P1_actor_depth21` and `deep_allow_P6_user_depth21`.

## Ablation experiment (not a fix)

`ablate/ablate.patch` is a patch against the published `cedar-policy-core` 4.15.0 source. It adds
two cargo features to a copy of the crate to see where the Rust time goes:

- `abl_noloc`: skip the per-node source-location copy in `Evaluator::partial_interpret`. This drops
  source locations from error messages.
- `abl_cond`: build each policy's condition `Expr` once (a thread-local cache keyed by the
  template pointer) instead of on every `Policy::condition()` call.

These are experiments to attribute time. They have not been proposed or tested upstream and are not
safe to use as they are.

```bash
./ablate/ablate.sh
```

The script copies the 4.15.0 source from your cargo registry into `build/ablate/` (the registry
itself is not modified), applies the patch there, builds four binaries (`none` is the unpatched
control built the same way) and runs `http_allow_P2_like` without a schema on base, p100 and p1000.
The four run at the same time on four consecutive vCPUs starting at `CPU`; set `SEQUENTIAL=1` to run them one after another.
Output: `results/ablate-<name>.tsv` and a summary table.

Result of one run (median ns per call, `http_allow_P2_like`, no schema; `logs/run-ablate.log`):

| patch | base (6 policies) | p100 | p1000 |
|---|---|---|---|
| none (control) | 7393 | 83205 | 859117 |
| `abl_noloc` | 5521 | 66601 | 687793 |
| `abl_cond` | 5638 | 54439 | 537698 |
| both | 3772 | 34593 | 380879 |

What is left after both patches (about 2.7x cedar-go at 6 policies) is tree walking with a `Result<PartialValue>` per node, `SmolStr` and `Arc` clones and SipHash entity lookups. That part is read from a sampling profile in the original investigation and was not ablated.

## Expected output ranges

These are the numbers from the two-pass run in `logs/run-fresh-clone.log` (median ns per call,
`http_allow_P2_like`, base scenario). Expect about plus or minus 10% on a shared VM, and treat the ratio
between engines as more stable than the absolute values.

| engine | median ns | p99 ns |
|---|---|---|
| cedar-go v1.9.4 | 1430 | 3260 |
| Rust 4.15.0, schema_all | 7325 | 7845 |
| Rust 4.15.0, noschema_all | 7330 | 7855 |
| Rust 4.11.0, noschema_all | 8429 | 9035 |

Scaling, median of the six base requests, mean ns per call:

| engine | base | e1k | e100k | p100 | p1000 | p100e1k |
|---|---|---|---|---|---|---|
| cedar-go v1.9.4 | 1404 | 1498 | 1835 | 15813 | 164225 | 17128 |
| Rust 4.15.0, schema | 6993 | 7110 | 7129 | 79778 | 840262 | 79571 |
| Rust 4.15.0, no schema | 7018 | 7121 | 7131 | 79146 | 843504 | 79740 |
| Rust 4.11.0, no schema | 8059 | 7953 | 8104 | 91312 | 922596 | 91096 |

Depth-21 membership, `deep_allow_P1_actor_depth21`, mean ns per call:

| engine | e1k | e100k | p100e1k |
|---|---|---|---|
| cedar-go v1.9.4 | 24946 | 29916 | 611169 |
| Rust 4.15.0 (no schema) | 7223 | 7255 | 88091 |
| Rust 4.11.0 (no schema) | 8116 | 8246 | 99830 |

Across all six base requests cedar-go is 1.2 to 1.5 us and Rust 4.15.0 is 5.7 to 7.4 us.

## Limits

- One machine, shared with other work, no CPU frequency control. A sequential run and a
  concurrent run of the same Rust build differed by about 10% in earlier trials of the original investigation.
- The harness calls the Rust library API directly. Calling it differently, for example through the
  CLI, which parses files on every call, gives different numbers.
- The policy set is small and the same policies are used for every scenario; the extra policies in
  p100 and p1000 never match and are cheap to reject, so those rows measure per-policy overhead,
  not heavy conditions.

## Layout

```
run.sh               build, run N passes, print tables
go/                  cedar-go harness
rust/                cedar-policy harness (Cargo.toml.in, per-version lock files)
inputs/              source policies, entities, schema
data/                generated scenarios (e100k is generated by run.sh)
scripts/             gen_data.py, summarize.py
ablate/              ablate.patch, ablate.sh
logs/                logs of the runs quoted above
```

## License

Apache-2.0, see `LICENSE`.
