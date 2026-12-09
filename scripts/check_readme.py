#!/usr/bin/env python3
"""Fail if the numbers in README.md differ from the measured data.

usage: python3 scripts/check_readme.py [--update] [README.md]

Checks two things:
  1. every table between <!-- table:NAME --> and <!-- /table --> equals the table built from
     docs/data/results.json and logs/ (--update rewrites them);
  2. every {{claim:NAME}} placeholder in the README text is a number that must be written
     in the README exactly as computed from the data. The README text itself is written with
     the number in place; the placeholder list is kept in CLAIMS below.
Exit status 1 on any mismatch.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_data as bd


def n(v):
    return f"{v:,}"


def table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def build(root):
    R = bd.results(root)
    RR = bd.rerun(root)
    AR = bd.ablate_rerun(root)
    T = {}
    names = ["`http_allow_P1_GET`", "`http_allow_P2_like`", "`http_deny_DELETE`", "`cred_allow_P3`",
             "`cred_deny_forbid_P4`", "`member_allow_P6_user_in_group`"]
    go = RR["per_request"][("go", "authorize")]
    ru = RR["per_request"][("rust415", "noschema_all")]
    T["decisions"] = table(["request", "cedar-go v1.9.4 (ns)", "Rust 4.15.0, no schema (ns)", "Rust / Go"],
                           [(a, n(g), n(r), f"{r/g:.1f}x") for a, g, r in zip(names, go, ru)])
    s = R["scaling_policies"]
    rows = [("cedar-go v1.9.4", s["go_1.9.4"]), ("Rust 4.15.0, schema", s["rust_4.15.0_schema"]),
            ("Rust 4.15.0, no schema", s["rust_4.15.0_noschema"]), ("Rust 4.11.0, no schema", s["rust_4.11.0_noschema"])]
    body = [(a, *[n(x) for x in v]) for a, v in rows]
    body.append(("Rust 4.15.0 (no schema) / Go", *[f"{r/g:.1f}x" for r, g in zip(s["rust_4.15.0_noschema"], s["go_1.9.4"])]))
    T["scaling"] = table(["mean ns per decision", "6 policies", "100 policies", "1000 policies"], body)
    e = R["scaling_entities"]
    T["entities"] = table(["mean ns per decision, 6 policies"] + [f"{x} entities" for x in e["labels"]],
                          [("cedar-go v1.9.4", *[n(x) for x in e["go_1.9.4"]]),
                           ("Rust 4.15.0, no schema", *[n(x) for x in e["rust_4.15.0_noschema"]])])
    d = R["depth21"]
    T["depth"] = table(["mean ns per decision", "cedar-go P1", "cedar-go P6", "Rust 4.15.0 P1", "Rust 4.15.0 P6"],
                       [(sc, n(d["go_P1"][i]), n(d["go_P6"][i]), n(d["rust_4.15.0_P1"][i]), n(d["rust_4.15.0_P6"][i]))
                        for i, sc in enumerate(d["scenarios"])])
    a = R["ablation"]
    rows = [(r[0], *[n(x) for x in r[1]]) for r in a["rows"]]
    rows.append(("cedar-go v1.9.4 (for comparison)", n(a["go_base"]), n(s["go_1.9.4"][1]), n(s["go_1.9.4"][2])))
    T["ablation"] = table(["patch (mean ns per decision)"] + a["columns"], rows)
    T["profile"] = table(["Rust self time", "share of samples"], [(f"`{f}`", f"{p}%") for f, p in R["profile_rust_self_percent"]])
    T["variants"] = table(["engine", "rebuilt on every call", "mean ns"], [(a_, b, n(c)) for a_, b, c in R["p2_per_call_variants"]])
    p2 = RR["p2"]
    def d_(o, r):
        return f"{(r - o) / o * 100:+.1f}%"
    orig = R["p2_base"]
    rr = [("`http_allow_P2_like`, cedar-go v1.9.4", orig["go_1.9.4"], p2[("go", "authorize")]["median"]),
          ("`http_allow_P2_like`, Rust 4.15.0 schema", orig["rust_4.15.0_schema_all"], p2[("rust415", "schema_all")]["median"]),
          ("`http_allow_P2_like`, Rust 4.15.0 no schema", orig["rust_4.15.0_noschema_all"], p2[("rust415", "noschema_all")]["median"]),
          ("`http_allow_P2_like`, Rust 4.11.0 no schema", orig["rust_4.11.0_noschema_all"], p2[("rust411", "noschema_all")]["median"]),
          ("1000 policies, cedar-go v1.9.4", s["go_1.9.4"][2], RR["scaling"][("go", "authorize")][4]),
          ("1000 policies, Rust 4.15.0 no schema", s["rust_4.15.0_noschema"][2], RR["scaling"][("rust415", "noschema_all")][4]),
          ("depth 21, 1,000 entities, cedar-go v1.9.4", d["go_P1"][0], RR["deep"][("go", "authorize", "e1k")][0]),
          ("depth 21, 1,000 entities, Rust 4.15.0 no schema", d["rust_4.15.0_P1"][0], RR["deep"][("rust415", "noschema_all", "e1k")][0])]
    T["rerun"] = table(["mean ns per decision", "original pass", "re-run", "difference"],
                       [(a_, n(o), n(r), d_(o, r)) for a_, o, r in rr])
    T["ablate_rerun"] = table(["patch"] + a["columns"], [(k, *[n(x) for x in AR[k]]) for k in ("none", "noloc", "cond", "both")])

    us = lambda v, k=2: f"{v/1000:.{k}f} µs"
    ratios = [r / g for g, r in zip(go, ru)]
    pv = {x[1]: x[2] for x in R["p2_per_call_variants"] if x[0] == "Rust 4.15.0"}
    ar = a["rows"]
    C = {
        "rust_schema": us(orig["rust_4.15.0_schema_all"]),
        "rust_noschema": us(orig["rust_4.15.0_noschema_all"]),
        "rust_noschema_ns": n(orig["rust_4.15.0_noschema_all"]) + " ns",
        "go": us(orig["go_1.9.4"]),
        "req_schema": n(pv["request and context parsed with schema"]) + " ns",
        "req_parse": n(pv["request and context parsed from JSON"]) + " ns",
        "authorizer_per_call": n(pv["Authorizer::new() on every call"]) + " ns",
        "go_range": f"{min(go)/1000:.2f} to {max(go)/1000:.2f} µs",
        "rust_range": f"{min(ru)/1000:.2f} to {max(ru)/1000:.2f} µs",
        "ratio_range": f"{min(ratios):.1f}x to {max(ratios):.1f}x",
        "go_per_policy": f"{s['go_1.9.4'][2] / 1000:.0f} ns",
        "rust_per_policy": f"{s['rust_4.15.0_noschema'][2] / 1000:.0f} ns",
        "go_1000": f"{s['go_1.9.4'][2] / 1000:.0f} µs",
        "rust_1000": f"{s['rust_4.15.0_noschema'][2] / 1000:.0f} µs",
        "rust_deep": us(d["rust_4.15.0_P1"][0], 1),
        "go_deep": us(d["go_P1"][0], 1),
        "rust_allocs": f"{R['alloc']['rust_4.15.0']['allocs']} allocations ({R['alloc']['rust_4.15.0']['bytes_kb']} KB)",
        "go_allocs": f"{R['alloc']['go_1.9.4']['allocs']} allocations ({R['alloc']['go_1.9.4']['bytes']} B)",
        "abl_base": f"{ar[0][1][0]/1000:.1f} µs to {ar[3][1][0]/1000:.1f} µs",
        "abl_1000": f"{ar[0][1][2]/1000:.0f} µs to {ar[3][1][2]/1000:.0f} µs",
        "abl_cond": f"{ar[0][1][0]/1000:.1f} to {ar[2][1][0]/1000:.1f} µs",
        "abl_noloc": f"{ar[0][1][0]/1000:.1f} to {ar[1][1][0]/1000:.1f} µs",
        "abl_remaining": f"{ar[3][1][0] / a['go_base']:.1f}x",
        "profile_samples": f"{R['profile_samples']} samples",
    }
    return T, C


def main():
    args = [x for x in sys.argv[1:] if not x.startswith("--")]
    path = args[0] if args else os.path.join(bd.ROOT, "README.md")
    update = "--update" in sys.argv
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    T, C = build(root)
    text = open(path).read()
    bad = []
    pat = re.compile(r"(<!-- table:(\w+) -->\n)(.*?)(<!-- /table -->)", re.S)
    seen = set()

    def sub(m):
        name = m.group(2)
        seen.add(name)
        want = T[name] + "\n"
        if m.group(3) != want:
            if not update:
                bad.append(f"table '{name}' differs from the data")
        return m.group(1) + want + m.group(4)

    new = pat.sub(sub, text)
    for name in T:
        if name not in seen:
            bad.append(f"table '{name}' is missing from the README")
    if update:
        open(path, "w").write(new)
    # claims: the README holds {{claim:name}} placeholders in the template, and the final text
    # must contain the computed string. After --update the placeholders are replaced by the values.
    if update:
        new = re.sub(r"\{\{claim:(\w+)\}\}", lambda m: C[m.group(1)], new)
        open(path, "w").write(new)
        text = new
    else:
        text = new
    for name, val in C.items():
        if val not in text:
            bad.append(f"claim '{name}': README does not contain '{val}'")
    if re.search(r"\{\{claim:", text):
        bad.append("unreplaced {{claim:...}} placeholder (run with --update)")
    if bad:
        print("README check FAILED:")
        for b in bad:
            print("  -", b)
        sys.exit(1)
    print(f"README check passed: {len(T)} tables and {len(C)} stated numbers match the data")


if __name__ == "__main__":
    main()
