# cedar-rust-vs-go-bench

A side-by-side benchmark of authorization calls in the Rust `cedar-policy` crate and in
[cedar-go](https://github.com/cedar-policy/cedar-go). Both engines get the same policy file, the same
entities file and the same request files, and the harness stops if their decisions differ.

This README holds the full findings. You do not need another document to read the results or to repeat them.

## The answer

**Question:** is the Rust engine slower than cedar-go because Rust validates with a schema and Go does not?

**No. The schema is not the cause. The gap is a per-policy cost inside the Rust engine.**

![Rust with and without a schema, against cedar-go](docs/img/02-schema.png)

`Authorizer::is_authorized` never reads the schema. With a schema on the entities and the request, Rust 4.15.0 takes
7.35 µs per decision. With no schema anywhere it takes 7.37 µs. cedar-go takes 1.43 µs, about 5x less.
A schema only costs time when it is used on every call: building the request with schema validation per call takes
20,489 ns, and parsing it without a schema takes 14,842 ns.

Test setup: 6 policies, 6 entities, release builds, one pinned vCPU, request built once, one 8-vCPU shared VM (AMD EPYC).

## Results

### Six decisions, 6 policies

![Time per decision for the six requests](docs/img/01-per-decision.png)

Across the six requests cedar-go takes 1.22 to 1.49 µs and Rust 4.15.0 takes 5.80 to 7.33 µs. The ratio is 4.7x to 5.1x.
Both engines return the same decision for every request. The table is read from `logs/run-fresh-clone.log` (median ns per call, two passes).

<!-- table:decisions -->
| request | cedar-go v1.9.4 (ns) | Rust 4.15.0, no schema (ns) | Rust / Go |
|---|---|---|---|
| `http_allow_P1_GET` | 1,378 | 6,999 | 5.1x |
| `http_allow_P2_like` | 1,430 | 7,330 | 5.1x |
| `http_deny_DELETE` | 1,327 | 6,644 | 5.0x |
| `cred_allow_P3` | 1,451 | 7,036 | 4.8x |
| `cred_deny_forbid_P4` | 1,487 | 7,086 | 4.8x |
| `member_allow_P6_user_in_group` | 1,224 | 5,798 | 4.7x |
<!-- /table -->

### Cost grows with the number of policies, in both engines

![Time per decision against policy count, log scale](docs/img/03-policy-scaling.png)

Both scale linearly and the ratio stays near 5x. Per policy that is about 167 ns in Go and about 833 ns in Rust.
At 1000 policies a decision takes 167 µs in Go and 833 µs in Rust.
The extra policies in the 100 and 1000 sets never match, so these rows measure per-policy overhead, not heavy conditions.

<!-- table:scaling -->
| mean ns per decision | 6 policies | 100 policies | 1000 policies |
|---|---|---|---|
| cedar-go v1.9.4 | 1,402 | 15,980 | 167,340 |
| Rust 4.15.0, schema | 6,948 | 81,046 | 882,388 |
| Rust 4.15.0, no schema | 7,006 | 80,058 | 833,430 |
| Rust 4.11.0, no schema | 8,244 | 92,910 | 932,170 |
| Rust 4.15.0 (no schema) / Go | 5.0x | 5.0x | 5.0x |
<!-- /table -->

### Entity count changes the result little

![Time per decision for 6, 1,000 and 100,000 entities](docs/img/04-entity-count.png)

<!-- table:entities -->
| mean ns per decision, 6 policies | 6 entities | 1,000 entities | 100,000 entities |
|---|---|---|---|
| cedar-go v1.9.4 | 1,402 | 1,503 | 1,760 |
| Rust 4.15.0, no schema | 7,006 | 7,040 | 7,414 |
<!-- /table -->

### Deep group nesting: Rust is faster

![Depth-21 membership check, Go against Rust](docs/img/07-depth21.png)

A membership check through a chain of 21 groups takes 7.3 µs in Rust 4.15.0 and 24.8 µs in cedar-go
(`deep_allow_P1_actor_depth21`, 1,000 entities). Rust precomputes ancestors when entities are loaded, so `in` is a hash lookup.
cedar-go walks the parents on every `in`. The cost of building those ancestor sets while loading entities was not measured.

<!-- table:depth -->
| mean ns per decision | cedar-go P1 | cedar-go P6 | Rust 4.15.0 P1 | Rust 4.15.0 P6 |
|---|---|---|---|---|
| 1,000 entities | 24,792 | 24,597 | 7,320 | 6,003 |
| 100,000 entities | 28,224 | 28,316 | 7,598 | 6,263 |
| 100 policies, 1,000 entities | 612,251 | 604,351 | 86,434 | 77,414 |
<!-- /table -->

## What each engine does per call

![One decision call in each engine](docs/img/08-per-call-flow.png)

Read from the source of cedar-go v1.9.4 and of cedar-policy and cedar-policy-core 4.15.0 (inferred from reading, not measured, except where the ablation below measures it).

| Step | Rust cedar-policy 4.15.0 | cedar-go v1.9.4 |
|---|---|---|
| Policy set | Parsed once into a `PolicySet`. Each call walks `pset.policies()` (`authorizer.rs:109`). | Parsed once. Each policy is compiled once into an evaluator closure tree: `policy.go:20` `eval.Compile(astIn)`, `internal/eval/compile.go:24-27` (constant folding, then `ToEval`). |
| Condition per policy | **Rebuilt on every call**: `p.condition()` (`evaluator.rs:398`, `ast/policy.rs:652`). `TemplateBody::condition` (`policy.rs:1171`) allocates `Expr::and(scope exprs, non-scope constraints.clone())` with source locations. | Nothing to rebuild. `po.eval.Eval(env)` (`authorize.go:39`). |
| Evaluation | Generic tree walk over `Expr` with partial-evaluation machinery. `partial_evaluate` returns `Either<bool, Expr>`. `partial_interpret` wraps every node: `res.map(\|pval\| pval.with_maybe_source_loc(expr.source_loc().cloned()))` (`evaluator.rs:433-440`). | Closures returning `(types.Value, error)`. No residuals, no per-node location. |
| Request | `Authorizer::is_authorized(&Request, ..)` clones it (`cedar-policy api.rs:1117`), then the core clones it again: `Evaluator::new(q.clone(), ..)` (`authorizer.rs:89`). | `cedar.Authorize(ps, entities, req)` takes the `Request` by value and builds an `eval.Env` on the stack (`authorize.go:23-29`). |
| Schema | Not read by `is_authorized`. Used only when building `Entities::from_json*(.., Some(&schema))`, `Context::from_json*` and `Request::new(.., Some(&schema))`. | None. The validator is a separate package that is not called. |
| Entities | Built once. Ancestors are precomputed at load (transitive closure), so `in` is a hash lookup (`evaluator.rs:829-833`, `is_descendant_of`). Lookup is `HashMap<EntityUID, Arc<Entity>>` with SipHash. | `EntityMap` built once (`json.Unmarshal`), not cloned per call. `in` walks parents on every call (`internal/eval/evalers.go:937-963`, `entityInOne`). |
| Response | Always builds a `PartialResponse` (six `Vec`s of `(PolicyID, Arc<Annotations>)`, clones `PolicyID` and annotations for each policy, `authorizer.rs:110`), then `concretize()` into `Response` with `Diagnostics`. | Always builds a `Diagnostic` (reasons, errors) (`authorize.go:30-61`). |
| Authorizer object | `Authorizer::new()` is cheap. Creating it on every call changed nothing (7,317 ns against 7,368 ns). | None. |
| Short-circuit | None, every policy is evaluated. | None, by design (comment at `authorize.go:33-37`). |

### Allocations per decision

![Allocations and bytes per decision](docs/img/05-allocations.png)

Rust 4.15.0 makes 91 allocations (13.2 KB) per decision for `http_allow_P2_like`, cedar-go makes 14 allocations (832 B).
Rust was counted with a counting allocator (`--features alloc_count` in `rust/src/main.rs`, which `run.sh` does not build). Go comes from `runtime.MemStats` and is in `logs/run-full-base.log`.

## Where the Rust time goes: an ablation experiment

![Patched copy of cedar-policy-core, before and after](docs/img/06-ablation.png)

> **This is an experiment, not a fix.** It uses a local patched copy of `cedar-policy-core` 4.15.0. The patches were not proposed or tested upstream,
> and the no-location build drops source locations from error messages. They show where the time goes.

The two steps marked orange in the diagram above were removed one at a time and together (`ablate/ablate.patch`, `http_allow_P2_like`, no schema).
Together they take the 6-policy case from 7.5 µs to 3.8 µs and 1000 policies from 874 µs to 389 µs.
Building the condition once alone: 7.5 to 5.7 µs. Skipping the location copy alone: 7.5 to 5.4 µs.

<!-- table:ablation -->
| patch (mean ns per decision) | 6 policies | 100 policies | 1000 policies |
|---|---|---|---|
| none (control) | 7,548 | 86,055 | 873,786 |
| abl_noloc | 5,385 | 70,579 | 767,368 |
| abl_cond | 5,690 | 53,979 | 556,623 |
| both | 3,807 | 34,606 | 388,930 |
| cedar-go v1.9.4 (for comparison) | 1,429 | 15,980 | 167,340 |
<!-- /table -->

What remains after both patches is about 2.7x over cedar-go. A sampling profile of the unpatched build points at tree walking with a `Result<PartialValue>` per node,
`SmolStr` and `Arc` clones and SipHash entity lookups. That split comes from the profile only and was not ablated.
The profile has 791 samples, so read it as a rough split:

<!-- table:profile -->
| Rust self time | share of samples |
|---|---|
| `Result::map` | 14.9% |
| `? (try trait)` | 12.5% |
| `SmolStr::clone` | 8.5% |
| `partial_interpret_internal` | 8.5% |
| `Expr::with_maybe_source_loc` | 4.8% |
| `Arc drop (atomic decrement)` | 4.7% |
| `map_err` | 4.6% |
| `Value::with_maybe_source_loc` | 3.8% |
<!-- /table -->

## What rebuilding things on every call costs

Mean ns per call for `http_allow_P2_like` when part of the work is repeated inside the timed loop. Building the request on every call adds about 1 µs in both engines.
Parsing JSON or re-loading entities on every call is not, in either engine.

<!-- table:variants -->
| engine | rebuilt on every call | mean ns |
|---|---|---|
| cedar-go 1.9.4 | request built once | 1,429 |
| cedar-go 1.9.4 | request and context rebuilt from values | 2,355 |
| cedar-go 1.9.4 | request and context parsed from JSON | 3,803 |
| cedar-go 1.9.4 | entities re-parsed from JSON | 30,075 |
| Rust 4.15.0 | request built once, no schema | 7,368 |
| Rust 4.15.0 | Authorizer::new() on every call | 7,317 |
| Rust 4.15.0 | decode reasons and errors | 7,483 |
| Rust 4.15.0 | request rebuilt from values | 8,697 |
| Rust 4.15.0 | request and context parsed from JSON | 14,842 |
| Rust 4.15.0 | request and context parsed with schema | 20,489 |
| Rust 4.15.0 | entities re-parsed from JSON | 38,517 |
<!-- /table -->

## Reproduce it

```bash
git clone https://github.com/csantanapr/cedar-rust-vs-go-bench
cd cedar-rust-vs-go-bench
./run.sh
```

`run.sh` generates the 100,000-entity input if needed, builds the Go harness and the Rust harness for both cedar-policy versions (about 6 minutes for both Rust versions, cold),
pins everything to vCPU 2, runs 3 passes one after another, and prints tables: base scenario mean ns for every request, median / min / max / p50 / p99 for `http_allow_P2_like`, scaling, and depth-21 membership.
The tables are also written to `results/summary.md`, raw rows to `results/pass<N>-*.tsv`.

| variable | default | meaning |
|---|---|---|
| `PASSES` | 3 | number of passes |
| `CPU` | 2 | vCPU to pin to (needs `taskset`) |
| `SCALING` | 1 | `0` runs the base scenario only |
| `FULL` | 0 | `1` runs every per-call variant (slow) |
| `RUST_VERSIONS` | `4.15.0 4.11.0` | cedar-policy versions to build and run |
| `SKIP_BUILD` | 0 | `1` reuses `build/` |

Schema on and off for Rust are the two variants `schema_all` (schema on entities and request) and `noschema_all` (no schema anywhere). Both are in the default run.
`FULL=1` adds schema on entities only (`ents_schema_req_none`), schema on the request only (`ents_none_req_schema`) and the per-call variants in the table above.

One cell by hand, after `./run.sh`:

```bash
taskset -c 2 build/bench-go -data data/base -scenario base -variants authorize -only http_allow_P2_like
taskset -c 2 build/bench-rust-4.15.0 -data data/base -scenario base -ver 4.15.0 \
  -variants noschema_all,schema_all -only http_allow_P2_like
```

The ablation: `./ablate/ablate.sh` copies the 4.15.0 source from your cargo registry into `build/ablate/` (the registry is not modified), applies `ablate/ablate.patch` there,
builds four binaries (`none` is the unpatched control built the same way) and runs them at the same time on four consecutive vCPUs starting at `CPU`.
Set `SEQUENTIAL=1` to run them one after another. Patch features: `abl_noloc` skips the per-node source-location copy in `Evaluator::partial_interpret`,
`abl_cond` builds each policy's condition `Expr` once (a thread-local cache keyed by the template pointer).

If the default Go module proxy is not reachable from your network, set `GOPROXY=direct GOSUMDB=off`. The runs in `logs/` used `GOTOOLCHAIN=local GOPROXY=direct GOSUMDB=off`.

Prerequisites: Linux, bash, python3, `taskset` (optional, from util-linux; without it the runs are not pinned), a Rust toolchain (tested with 1.98.1) and Go 1.26 or newer (tested with 1.27.3),
with network access to crates.io and the Go modules on the first build. About 1.5 GB of disk for the build directories (about 3 GB with the ablation) and about 15 MB for the generated 100,000-entity data.

| component | version |
|---|---|
| cedar-go | v1.9.4 (`go/go.mod`) |
| cedar-policy | 4.15.0 and 4.11.0, pinned with `=` and with committed lock files in `rust/locks/` |
| Rust | 1.98.1, release profile with `lto = true`, `codegen-units = 1` |
| Go | 1.27.3, `GOMAXPROCS=1` set by the pinned CPU |

### Charts and the number check

The charts are drawn from the measured numbers by a script, and a second script fails if this README disagrees with them.

```bash
pip install -r scripts/requirements-charts.txt
python3 scripts/make_charts.py          # rewrites docs/img/*.png from docs/data/results.json and logs/
python3 scripts/check_readme.py         # exits 1 if a number or table in this README differs from the data
python3 scripts/check_readme.py --update   # regenerates the tables between the table markers
```

`docs/data/results.json` holds the numbers of the original measurement pass (the headline results above).
`logs/run-fresh-clone.log` and `logs/run-ablate.log` are an independent re-run and are read directly.

## How the original pass and the re-run compare

The headline numbers above come from the original pass. The same benchmark was then run again from a fresh clone (`PASSES=2 ./run.sh`, exit 0, `logs/run-fresh-clone.log`, `logs/run-ablate.log`).
The two agree within the 10% noise of a shared VM, and the ratios are stable.

<!-- table:rerun -->
| mean ns per decision | original pass | re-run | difference |
|---|---|---|---|
| `http_allow_P2_like`, cedar-go v1.9.4 | 1,429 | 1,430 | +0.1% |
| `http_allow_P2_like`, Rust 4.15.0 schema | 7,351 | 7,325 | -0.4% |
| `http_allow_P2_like`, Rust 4.15.0 no schema | 7,368 | 7,330 | -0.5% |
| `http_allow_P2_like`, Rust 4.11.0 no schema | 8,523 | 8,429 | -1.1% |
| 1000 policies, cedar-go v1.9.4 | 167,340 | 164,225 | -1.9% |
| 1000 policies, Rust 4.15.0 no schema | 833,430 | 843,504 | +1.2% |
| depth 21, 1,000 entities, cedar-go v1.9.4 | 24,792 | 24,946 | +0.6% |
| depth 21, 1,000 entities, Rust 4.15.0 no schema | 7,320 | 7,223 | -1.3% |
<!-- /table -->

Ablation in the re-run (median ns per call, `http_allow_P2_like`, no schema; `logs/run-ablate.log`):

<!-- table:ablate_rerun -->
| patch | 6 policies | 100 policies | 1000 policies |
|---|---|---|---|
| none | 7,393 | 83,205 | 859,117 |
| noloc | 5,521 | 66,601 | 687,793 |
| cond | 5,638 | 54,439 | 537,698 |
| both | 3,772 | 34,593 | 380,879 |
<!-- /table -->

## What was not tested

| Not tested | Why it matters |
|---|---|
| More than one full pass for the headline numbers | The 5 runs in each cell share one process. A sequential Rust run gave 6.6 µs for `http_allow_P2_like` where the concurrent pass gave 7.35 µs. Treat absolute numbers as plus or minus 10% and the ratios as more stable. |
| CPU frequency | The VM gives no control of it. |
| Other machines, OSes, macOS and arm64 | Everything ran on one AMD EPYC VM type with Linux. |
| Time to load 100,000 entities into Rust (the ancestor closure), and memory use beyond allocations per call | The deep-nesting win for Rust does not include this cost. |
| Other cedar-go versions, non-default `cedar-policy` cargo features, GOMAXPROCS above 1, templates, extension types, `is_authorized_partial`, the Cedar CLI | Only the library API in the harnesses was called. Calling it differently, for example through the CLI that parses files on every call, gives different numbers. |
| The ablation patches against other `cedar-policy-core` versions, or upstream | They are local experiments. |
| A `perf` flame graph | `perf` was not available. The Rust profile has few samples. |
| The split of what remains after both patches | Inferred from the profile, not ablated. |
| The original pass's raw logs | They are not in this repository. The re-run logs are, and the numbers of the original pass are in `docs/data/results.json`. The allocation counts for Rust come from the original pass only. |

## Inputs

`inputs/` holds the three source files: `policies.cedar` (6 policies, `P1` to `P6`), `entities.json` and `substrate.cedarschema`.
`scripts/gen_data.py` writes `data/<scenario>/` (`policies.cedar`, `entities.json`, `requests.json`) and is deterministic. Everything except `data/e100k/` is committed.

| scenario | policies | entities |
|---|---|---|
| base | 6 | 6 |
| e1k, e100k | 6 | 1,000 / 100,000: a chain of 20 nested groups under `team-a`, filler actors spread over it |
| p100, p1000 | 100 / 1,000: extra policies that never match, half use `principal in team-a` | 6 |
| p100e1k | 100 | 1,000 |

The schema differs from `inputs/substrate.cedarschema` by one line, `entity Atespace in [Atespace];`, so the nested chain is schema-valid.

Requests: `http_allow_P1_GET`, `http_allow_P2_like` (a `like` pattern), `http_deny_DELETE` (no permit), `cred_allow_P3`, `cred_deny_forbid_P4` (forbid wins),
`member_allow_P6_user_in_group` (`principal in`, `resource in`, `action in [..]`). Scenarios with nesting add `deep_allow_P1_actor_depth21` and `deep_allow_P6_user_depth21`.

## How it measures

Mean ns per `is_authorized` / `Authorize` call, with the request, the policy set and the entities built once outside the timed loop.
Each run is about 250 ms of calls after a warm-up of half a run. The harness reports the median of 5 runs, and the median of those across passes.
p50 and p99 come from 50,000 individually timed calls (5,000 in the scaling scenarios) and include the clock read (about 47 ns in Go, about 25 ns in Rust).
Both harnesses exit if a decision differs from the expected one in `requests.json`.

## Layout

```
run.sh               build, run N passes, print tables
go/                  cedar-go harness
rust/                cedar-policy harness (Cargo.toml.in, per-version lock files)
inputs/              source policies, entities, schema
data/                generated scenarios (e100k is generated by run.sh)
scripts/             gen_data.py, summarize.py, make_charts.py, check_readme.py
docs/img/            the charts in this README
docs/data/           the numbers the charts and the README check read
ablate/              ablate.patch, ablate.sh
logs/                logs of the re-run quoted above
```

## License

Apache-2.0, see `LICENSE`.
