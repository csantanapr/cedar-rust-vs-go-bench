// Rust side of the side-by-side. Same inputs as the Go side (../data/<scenario>/).
// Timing method is identical to go/main.go: warm-up; RUNS runs of N calls (mean ns/call per run ->
// median/min/max); then SAMPLES individually timed calls -> p50/p99 (they include the clock read).
use cedar_policy::*;
use std::hint::black_box;
use std::str::FromStr;
use std::time::{Duration, Instant};

#[cfg(feature = "alloc_count")]
mod counting {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    pub static ALLOCS: AtomicU64 = AtomicU64::new(0);
    pub static BYTES: AtomicU64 = AtomicU64::new(0);
    pub struct C;
    unsafe impl GlobalAlloc for C {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { ALLOCS.fetch_add(1, Relaxed); BYTES.fetch_add(l.size() as u64, Relaxed); System.alloc(l) }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { System.dealloc(p, l) }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 { ALLOCS.fetch_add(1, Relaxed); BYTES.fetch_add(n as u64, Relaxed); System.realloc(p, l, n) }
    }
}
#[cfg(feature = "alloc_count")]
#[global_allocator]
static A: counting::C = counting::C;

fn arg(name: &str, default: &str) -> String {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).map(|i| a[i + 1].clone()).unwrap_or(default.to_string())
}

fn med(v: &mut Vec<f64>) -> f64 { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[v.len() / 2] }

fn main() {
    let dir = arg("-data", "");
    let scen = arg("-scenario", "");
    let variants = arg("-variants", "schema_all");
    let runs: usize = arg("-runs", "7").parse().unwrap();
    let target = Duration::from_millis(arg("-target-ms", "400").parse().unwrap());
    let samples: usize = arg("-samples", "100000").parse().unwrap();
    let only = arg("-only", "");
    let ver = arg("-ver", "?");

    let pol = std::fs::read_to_string(format!("{dir}/policies.cedar")).unwrap();
    let ent = std::fs::read_to_string(format!("{dir}/entities.json")).unwrap();
    let sch = std::fs::read_to_string(format!("{dir}/../substrate.cedarschema")).unwrap();
    let reqs: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/requests.json")).unwrap()).unwrap();
    let (schema, _) = Schema::from_cedarschema_str(&sch).unwrap();
    let ps = PolicySet::from_str(&pol).unwrap();
    let ents_s = Entities::from_json_str(&ent, Some(&schema)).unwrap(); // with schema
    let ents_n = Entities::from_json_str(&ent, None).unwrap(); // no schema
    let az = Authorizer::new();

    let t0 = Instant::now();
    for _ in 0..1_000_000 { black_box(Instant::now()); }
    let clk = t0.elapsed().as_nanos() as f64 / 1e6;
    println!("#rust cedar-policy={ver} clock_read_ns={clk:.1} scenario={scen}");

    let uid = |s: &str| EntityUid::from_str(s).unwrap();
    for v in variants.split(',') {
        for r in reqs.as_array().unwrap() {
            let name = r["name"].as_str().unwrap();
            if !only.is_empty() && only != name { continue; }
            let p = format!("{}::\"{}\"", r["ptype"].as_str().unwrap(), r["pid"].as_str().unwrap());
            let a = format!("Substrate::Action::\"{}\"", r["action"].as_str().unwrap());
            let rs = format!("{}::\"{}\"", r["rtype"].as_str().unwrap(), r["rid"].as_str().unwrap());
            let ctxj = serde_json::to_string(&r["context"]).unwrap();
            let want = r["expect"].as_str().unwrap() == "allow";
            let req_s = Request::new(uid(&p), uid(&a), uid(&rs), Context::from_json_str(&ctxj, Some((&schema, &uid(&a)))).unwrap(), Some(&schema)).unwrap();
            let req_n = Request::new(uid(&p), uid(&a), uid(&rs), Context::from_json_str(&ctxj, None).unwrap(), None).unwrap();
            let pairs: Vec<(String, serde_json::Value)> = r["context"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let ptn = |s: &str| -> (EntityTypeName, EntityId) {
                let u = uid(s); (u.type_name().clone(), u.id().clone())
            };
            let (pt, pi) = ptn(&p); let (at, ai) = ptn(&a); let (rt, ri) = ptn(&rs);

            let mut call: Box<dyn FnMut() -> bool> = match v {
                // --- request built once ---
                "schema_all" => Box::new(|| az.is_authorized(black_box(&req_s), &ps, &ents_s).decision() == Decision::Allow),
                "noschema_all" => Box::new(|| az.is_authorized(black_box(&req_n), &ps, &ents_n).decision() == Decision::Allow),
                "ents_schema_req_none" => Box::new(|| az.is_authorized(black_box(&req_n), &ps, &ents_s).decision() == Decision::Allow),
                "ents_none_req_schema" => Box::new(|| az.is_authorized(black_box(&req_s), &ps, &ents_n).decision() == Decision::Allow),
                // + decode the response like a caller that logs reasons/errors
                "decode" => Box::new(|| {
                    let resp = az.is_authorized(black_box(&req_n), &ps, &ents_n);
                    let mut n = resp.diagnostics().errors().count();
                    for id in resp.diagnostics().reason() { n += id.to_string().len(); }
                    black_box(n);
                    resp.decision() == Decision::Allow
                }),
                // --- request built per call (like the Go harness builds a Request per call) ---
                "req_per_call_parse" => Box::new(|| {
                    let ctx = Context::from_json_str(&ctxj, None).unwrap();
                    let req = Request::new(uid(&p), uid(&a), uid(&rs), ctx, None).unwrap();
                    az.is_authorized(&req, &ps, &ents_n).decision() == Decision::Allow
                }),
                "req_per_call_struct" => Box::new(|| {
                    let ctx = Context::from_pairs(pairs.iter().map(|(k, v)| (k.clone(), match v {
                        serde_json::Value::String(s) => RestrictedExpression::new_string(s.clone()),
                        serde_json::Value::Bool(b) => RestrictedExpression::new_bool(*b),
                        serde_json::Value::Number(n) => RestrictedExpression::new_long(n.as_i64().unwrap()),
                        _ => unreachable!(),
                    }))).unwrap();
                    let req = Request::new(
                        EntityUid::from_type_name_and_id(pt.clone(), pi.clone()),
                        EntityUid::from_type_name_and_id(at.clone(), ai.clone()),
                        EntityUid::from_type_name_and_id(rt.clone(), ri.clone()), ctx, None).unwrap();
                    az.is_authorized(&req, &ps, &ents_n).decision() == Decision::Allow
                }),
                "req_per_call_schema" => Box::new(|| {
                    let ctx = Context::from_json_str(&ctxj, Some((&schema, &uid(&a)))).unwrap();
                    let req = Request::new(uid(&p), uid(&a), uid(&rs), ctx, Some(&schema)).unwrap();
                    az.is_authorized(&req, &ps, &ents_s).decision() == Decision::Allow
                }),
                "authorizer_per_call" => Box::new(|| Authorizer::new().is_authorized(black_box(&req_n), &ps, &ents_n).decision() == Decision::Allow),
                "ents_per_call" => Box::new(|| {
                    let e = Entities::from_json_str(&ent, None).unwrap();
                    az.is_authorized(black_box(&req_n), &ps, &e).decision() == Decision::Allow
                }),
                other => panic!("unknown variant {other}"),
            };
            if call() != want { eprintln!("WRONG DECISION {v} {name}"); std::process::exit(2); }
            // calibrate
            let mut n: u64 = 1;
            loop {
                let t = Instant::now();
                for _ in 0..n { black_box(call()); }
                let e = t.elapsed();
                if e > target / 8 || n > 1 << 26 {
                    let per = e.as_nanos() as f64 / n as f64;
                    n = ((target.as_nanos() as f64 / per) as u64).max(1);
                    break;
                }
                n *= 4;
            }
            for _ in 0..n / 2 + 1 { black_box(call()); }
            #[cfg(feature = "alloc_count")]
            let (a0, b0) = (counting::ALLOCS.load(std::sync::atomic::Ordering::Relaxed), counting::BYTES.load(std::sync::atomic::Ordering::Relaxed));
            let mut rn = vec![];
            for _ in 0..runs {
                let t = Instant::now();
                for _ in 0..n { black_box(call()); }
                rn.push(t.elapsed().as_nanos() as f64 / n as f64);
            }
            #[cfg(feature = "alloc_count")]
            let (allocs, bytes) = {
                let calls = (n * runs as u64) as f64;
                ((counting::ALLOCS.load(std::sync::atomic::Ordering::Relaxed) - a0) as f64 / calls, (counting::BYTES.load(std::sync::atomic::Ordering::Relaxed) - b0) as f64 / calls)
            };
            #[cfg(not(feature = "alloc_count"))]
            let (allocs, bytes) = (f64::NAN, f64::NAN);
            let mut ps_: Vec<f64> = (0..samples).map(|_| { let t = Instant::now(); black_box(call()); t.elapsed().as_nanos() as f64 }).collect();
            ps_.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let mut rn2 = rn.clone();
            let m = med(&mut rn2);
            println!("RUST\tcedar-policy-{ver}\t{scen}\t{v}\t{name}\tmedian_ns={m:.0}\tmin={:.0}\tmax={:.0}\tp50={:.0}\tp99={:.0}\tallocs={allocs:.1}\tbytes={bytes:.0}\tn={n}",
                rn2[0], rn2[rn2.len() - 1], ps_[ps_.len() / 2], ps_[ps_.len() * 99 / 100]);
        }
    }
}
