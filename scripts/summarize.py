#!/usr/bin/env python3
"""Turn results/pass<N>-*.tsv into markdown tables. usage: summarize.py <pass> [pass ...]"""
import glob, sys, collections, statistics
passes = sys.argv[1:] or ["a"]
rows = []
for p in passes:
    for f in sorted(glob.glob(f"results/pass{p}-*.tsv")):
        for line in open(f):
            if not (line.startswith("GO\t") or line.startswith("RUST\t")): continue
            t = line.rstrip("\n").split("\t")
            kv = dict(x.split("=", 1) for x in t[5:])
            rows.append(dict(engine=t[1], scen=t[2], var=t[3], req=t[4], p=p, **{k: float(v) for k, v in kv.items()}))
by = collections.defaultdict(list)
for r in rows: by[(r["engine"], r["scen"], r["var"], r["req"])].append(r)
def agg(key, field):  # median over passes of the per-pass median
    v = [r[field] for r in by[key]]
    return statistics.median(v) if v else float("nan")
engines = sorted({r["engine"] for r in rows})
reqs_base = ["http_allow_P1_GET","http_allow_P2_like","http_deny_DELETE","cred_allow_P3","cred_deny_forbid_P4","member_allow_P6_user_in_group"]
print("### Base scenario: mean ns/call (median of runs; median over passes %s)\n" % ",".join(passes))
print("| engine | variant | " + " | ".join(r.replace("_"," ") for r in reqs_base) + " | allocs/call | B/call |")
print("|---|---|" + "---|"*(len(reqs_base)+2))
for e in engines:
    vs = []
    for (en, sc, v, rq) in by:
        if en == e and sc == "base" and v not in vs: vs.append(v)
    for v in vs:
        cells = [f'{agg((e,"base",v,r),"median_ns"):.0f}' for r in reqs_base]
        a = agg((e,"base",v,"http_allow_P2_like"),"allocs"); b = agg((e,"base",v,"http_allow_P2_like"),"bytes")
        print(f"| {e} | {v} | " + " | ".join(cells) + f" | {a:.0f} | {b:.0f} |")
print("\n### Base scenario, request http_allow_P2_like: median / min / max of runs, per-call p50 / p99 (ns)\n")
print("| engine | variant | median | min | max | p50 | p99 |\n|---|---|---|---|---|---|---|")
for e in engines:
    for (en, sc, v, rq) in by:
        if en == e and sc == "base" and rq == "http_allow_P2_like":
            k = (e,sc,v,rq)
            print(f"| {e} | {v} | {agg(k,'median_ns'):.0f} | {min(r['min'] for r in by[k]):.0f} | {max(r['max'] for r in by[k]):.0f} | {agg(k,'p50'):.0f} | {agg(k,'p99'):.0f} |")
print("\n### Scaling (mean ns/call, median over requests that exist in every scenario; p99 of http_allow_P2_like)\n")
scens = []
for (en, sc, v, rq) in by:
    if sc not in scens: scens.append(sc)
print("| engine | variant | " + " | ".join(scens) + " |\n|---|---|" + "---|"*len(scens))
seen = []
for (en, sc, v, rq) in by:
    if (en, v) in seen: continue
    seen.append((en, v))
    cells = []
    for s in scens:
        vals = [agg(k, "median_ns") for k in by if k[0]==en and k[1]==s and k[2]==v and k[3] in reqs_base]
        cells.append(f"{statistics.median(vals):.0f}" if vals else "-")
    if sum(c != "-" for c in cells) > 1: print(f"| {en} | {v} | " + " | ".join(cells) + " |")
print("\n### Deep-membership requests (depth-21 chain), mean ns/call\n")
for e in engines:
    for (en, sc, v, rq) in by:
        pass
print("| engine | variant | scenario | deep_allow_P1_actor_depth21 | deep_allow_P6_user_depth21 |\n|---|---|---|---|---|")
done = set()
for (en, sc, v, rq) in by:
    if rq.startswith("deep_") and (en, sc, v) not in done:
        done.add((en, sc, v))
        print(f"| {en} | {v} | {sc} | {agg((en,sc,v,'deep_allow_P1_actor_depth21'),'median_ns'):.0f} | {agg((en,sc,v,'deep_allow_P6_user_depth21'),'median_ns'):.0f} |")
