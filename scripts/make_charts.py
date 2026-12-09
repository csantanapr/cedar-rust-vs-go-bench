#!/usr/bin/env python3
"""Render the README charts into docs/img/ from the measured numbers.

usage: python3 scripts/make_charts.py          (needs matplotlib, see scripts/requirements-charts.txt)

Inputs: docs/data/results.json and logs/run-fresh-clone.log. No number is typed in here.
"""
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_data as bd

GO, RUST, RUST2, GREY = "#1f9d8b", "#d9622b", "#e9a37c", "#8a8f98"
OUT = os.path.join(bd.ROOT, "docs", "img")
R = bd.results()
RR = bd.rerun()
plt.rcParams.update({"font.size": 12, "axes.spines.top": False, "axes.spines.right": False,
                     "figure.dpi": 100, "savefig.dpi": 150, "font.family": "DejaVu Sans"})


def fmt(v):
    return f"{v:,.0f}"


def save(fig, name):
    os.makedirs(OUT, exist_ok=True)
    fig.savefig(os.path.join(OUT, name), bbox_inches="tight", facecolor="white")
    plt.close(fig)


def hbars(title, labels, values, colors, unit="ns", subtitle=None, size=(9, None), xmax=None, fmt_fn=fmt):
    h = size[1] or 0.55 * len(labels) + 1.4
    fig, ax = plt.subplots(figsize=(size[0], h))
    y = range(len(labels))
    ax.barh(list(y), values, color=colors, height=0.62)
    ax.set_yticks(list(y))
    ax.set_yticklabels(labels)
    ax.invert_yaxis()
    top = xmax or max(values) * 1.22
    ax.set_xlim(0, top)
    for i, v in enumerate(values):
        ax.text(v + top * 0.01, i, f"{fmt_fn(v)} {unit}", va="center", fontweight="bold")
    ax.set_xticks([])
    ax.spines["bottom"].set_visible(False)
    ax.set_title(title, loc="left", fontweight="bold")
    if subtitle:
        fig.text(0.0, -0.02, subtitle, fontsize=10, color="#555", ha="left", va="top")
    return fig, ax


# 1. per decision, six requests (re-run log)
def chart_per_decision():
    names = ["P1 GET", "P2 like", "DELETE (deny)", "P3 cred", "P4 forbid", "P6 in-group"]
    go = RR["per_request"][("go", "authorize")]
    ru = RR["per_request"][("rust415", "noschema_all")]
    fig, ax = plt.subplots(figsize=(10, 4.6))
    n = len(names)
    w = 0.38
    xs = range(n)
    ax.bar([x - w / 2 for x in xs], go, w, color=GO, label="cedar-go v1.9.4")
    ax.bar([x + w / 2 for x in xs], ru, w, color=RUST, label="Rust cedar-policy 4.15.0")
    for x, g, r in zip(xs, go, ru):
        ax.text(x - w / 2, g + 120, f"{g/1000:.2f}", ha="center", fontsize=10)
        ax.text(x + w / 2, r + 120, f"{r/1000:.2f}", ha="center", fontsize=10)
        ax.text(x, max(g, r) + 700, f"{r/g:.1f}x", ha="center", fontweight="bold", color="#444")
    ax.set_xticks(list(xs))
    ax.set_xticklabels(names)
    ax.set_ylim(0, 11000)
    ax.set_yticks([])
    ax.spines["left"].set_visible(False)
    ax.legend(frameon=False, loc="upper center", ncol=2)
    ax.set_title("Same 6 policies, 6 entities, six requests: time per decision (µs)", loc="left", fontweight="bold")
    save(fig, "01-per-decision.png")


# 2. schema on and off
def chart_schema():
    p = R["p2_base"]
    labels = ["cedar-go v1.9.4 (no schema concept)", "Rust 4.15.0, schema on entities and request",
              "Rust 4.15.0, no schema anywhere", "Rust 4.15.0, schema on entities only",
              "Rust 4.15.0, schema on request only"]
    vals = [p["go_1.9.4"], p["rust_4.15.0_schema_all"], p["rust_4.15.0_noschema_all"],
            p["rust_4.15.0_schema_entities_only"], p["rust_4.15.0_schema_request_only"]]
    fig, ax = hbars("The schema is not the cause: Rust is the same with and without it",
                    labels, vals, [GO, RUST, RUST, RUST2, RUST2], size=(10, 3.6))
    save(fig, "02-schema.png")


# 3. time vs policy count (log-log)
def chart_policies():
    s = R["scaling_policies"]
    xs = [6, 100, 1000]
    fig, ax = plt.subplots(figsize=(9, 5.2))
    series = [("go_1.9.4", "cedar-go v1.9.4", GO, "-", "o"),
              ("rust_4.15.0_schema", "Rust 4.15.0, schema", RUST, "-", "o"),
              ("rust_4.15.0_noschema", "Rust 4.15.0, no schema", RUST, "--", "s"),
              ("rust_4.11.0_noschema", "Rust 4.11.0, no schema", RUST2, "-", "o")]
    for key, lab, col, ls, mk in series:
        ax.plot(xs, s[key], ls, color=col, marker=mk, linewidth=2.4, label=lab)
    for x, v in zip(xs, s["go_1.9.4"]):
        ax.annotate(f"{v/1000:.1f} µs" if v < 100000 else f"{v/1000:.0f} µs", (x, v), textcoords="offset points",
                    xytext=(0, -18), ha="center", color=GO, fontweight="bold", fontsize=10)
    for x, v in zip(xs, s["rust_4.15.0_noschema"]):
        ax.annotate(f"{v/1000:.1f} µs" if v < 100000 else f"{v/1000:.0f} µs", (x, v), textcoords="offset points",
                    xytext=(0, 10), ha="center", color=RUST, fontweight="bold", fontsize=10)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks(xs)
    ax.set_xticklabels(["6", "100", "1000"])
    ax.set_yticks([1000, 10000, 100000, 1000000])
    ax.set_yticklabels(["1 µs", "10 µs", "100 µs", "1 ms"])
    ax.set_xlabel("policies in the set")
    ax.set_ylim(700, 2.5e6)
    ax.grid(alpha=0.25)
    ax.legend(frameon=False, loc="upper left")
    ax.set_title("Both engines scale linearly with policy count; the ratio stays near 5x", loc="left", fontweight="bold")
    save(fig, "03-policy-scaling.png")


# 4. entity count
def chart_entities():
    s = R["scaling_entities"]
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.8), sharey=False)
    for ax, key, col, name in ((axes[0], "go_1.9.4", GO, "cedar-go v1.9.4"),
                               (axes[1], "rust_4.15.0_noschema", RUST, "Rust 4.15.0, no schema")):
        v = s[key]
        ax.bar(s["labels"], v, color=col, width=0.55)
        ax.set_ylim(0, max(v) * 1.25)
        for i, x in enumerate(v):
            ax.text(i, x + max(v) * 0.03, f"{fmt(x)} ns", ha="center", fontweight="bold", fontsize=11)
        ax.set_yticks([])
        ax.spines["left"].set_visible(False)
        ax.set_title(name, color=col, fontweight="bold")
        ax.set_xlabel("entities")
    fig.suptitle("Entity count matters little (same 6 policies)", x=0.01, ha="left", fontweight="bold", y=1.03)
    save(fig, "04-entity-count.png")


# 5. allocations
def chart_alloc():
    a = R["alloc"]
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.2))
    fig.subplots_adjust(wspace=0.55)
    axes[0].barh(["Rust 4.15.0", "cedar-go"], [a["rust_4.15.0"]["allocs"], a["go_1.9.4"]["allocs"]], color=[RUST, GO], height=0.55)
    axes[0].set_title("allocations per decision", loc="left", fontweight="bold", fontsize=12)
    for i, v in enumerate([a["rust_4.15.0"]["allocs"], a["go_1.9.4"]["allocs"]]):
        axes[0].text(v + 1.5, i, f"{v}", va="center", fontweight="bold")
    kb = [a["rust_4.15.0"]["bytes_kb"], a["go_1.9.4"]["bytes"] / 1000]
    axes[1].barh(["Rust 4.15.0", "cedar-go"], kb, color=[RUST, GO], height=0.55)
    axes[1].set_title("bytes allocated per decision", loc="left", fontweight="bold", fontsize=12)
    axes[1].text(kb[0] + 0.3, 0, f"{a['rust_4.15.0']['bytes_kb']} KB", va="center", fontweight="bold")
    axes[1].text(kb[1] + 0.3, 1, f"{a['go_1.9.4']['bytes']} B", va="center", fontweight="bold")
    for ax in axes:
        ax.invert_yaxis()
        ax.set_xticks([])
        ax.spines["bottom"].set_visible(False)
    axes[0].set_xlim(0, 110)
    axes[1].set_xlim(0, 16)
    save(fig, "05-allocations.png")


# 6. ablation
def chart_ablation():
    ab = R["ablation"]
    names = {"none (control)": "unpatched control", "abl_noloc": "skip per-node source-location copy",
             "abl_cond": "build each condition once", "both": "both changes"}
    cols = {"none (control)": RUST, "abl_noloc": RUST2, "abl_cond": RUST2, "both": "#a8431a"}
    fig, axes = plt.subplots(1, 3, figsize=(13, 4.6))
    for j, ax in enumerate(axes):
        labels = [names[r[0]] for r in ab["rows"]]
        vals = [r[1][j] for r in ab["rows"]]
        if j == 0:
            labels.append("cedar-go v1.9.4")
            vals.append(ab["go_base"])
        else:
            gk = {1: R["scaling_policies"]["go_1.9.4"][1], 2: R["scaling_policies"]["go_1.9.4"][2]}[j]
            labels.append("cedar-go v1.9.4")
            vals.append(gk)
        colors = [cols[r[0]] for r in ab["rows"]] + [GO]
        ax.barh(range(len(vals)), vals, color=colors, height=0.62)
        ax.invert_yaxis()
        ax.set_yticks(range(len(vals)))
        ax.set_yticklabels(labels if j == 0 else [""] * len(vals), fontsize=11)
        top = max(vals) * 1.32
        ax.set_xlim(0, top)
        for i, v in enumerate(vals):
            ax.text(v + top * 0.01, i, f"{v/1000:.1f} µs" if v < 100000 else f"{v/1000:.0f} µs", va="center", fontweight="bold", fontsize=10)
        ax.set_xticks([])
        ax.spines["bottom"].set_visible(False)
        ax.set_title(ab["columns"][j], loc="left", fontweight="bold")
    fig.suptitle("Experiment, not a fix: patched local copy of cedar-policy-core 4.15.0, before and after",
                 x=0.01, ha="left", fontweight="bold", y=1.02)
    save(fig, "06-ablation.png")


# 7. depth 21
def chart_depth():
    d = R["depth21"]
    fig, axes = plt.subplots(1, 3, figsize=(13, 4.0))
    for j, ax in enumerate(axes):
        vals = [d["go_P1"][j], d["rust_4.15.0_P1"][j]]
        ax.bar(["cedar-go", "Rust 4.15.0"], vals, color=[GO, RUST], width=0.55)
        top = max(vals) * 1.28
        ax.set_ylim(0, top)
        for i, v in enumerate(vals):
            ax.text(i, v + top * 0.02, f"{v/1000:.1f} µs" if v < 100000 else f"{v/1000:.0f} µs", ha="center", fontweight="bold")
        ax.text(0.5, top * 0.93, f"Go is {vals[0]/vals[1]:.1f}x slower", ha="center", color="#444")
        ax.set_yticks([])
        ax.spines["left"].set_visible(False)
        ax.set_title(d["scenarios"][j], loc="left", fontsize=12, fontweight="bold")
    fig.suptitle("Depth-21 group membership (deep_allow_P1_actor_depth21): Rust is faster", x=0.01, ha="left", fontweight="bold", y=1.03)
    save(fig, "07-depth21.png")


# 8. what each engine does per call (diagram)
def box(ax, x, y, w, h, text, fc, ec="#444", fs=9.5, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.01,rounding_size=0.015", fc=fc, ec=ec, lw=1.2))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, fontweight="bold" if bold else "normal", wrap=True)


def chart_flow():
    fig, ax = plt.subplots(figsize=(12, 7.6))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ONCE, CALL, HOT = "#d8f0ec", "#f1f1f1", "#f6c3a8"
    ax.text(0.01, 1.0, "One decision call, side by side", fontsize=14, fontweight="bold", va="top")
    for x0, title, col in ((0.01, "cedar-go v1.9.4", GO), (0.52, "Rust cedar-policy 4.15.0", RUST)):
        ax.text(x0, 0.92, title, fontsize=13, fontweight="bold", color=col)
    ax.text(0.01, 0.875, "BUILT ONCE", fontsize=9, color="#666")
    ax.text(0.52, 0.875, "BUILT ONCE", fontsize=9, color="#666")
    w = 0.47
    L = 0.01
    Rx = 0.52
    box(ax, L, 0.775, w, 0.085, "Parse policies once. Compile each policy\ninto a closure tree (constant folding first)", ONCE)
    box(ax, L, 0.68, w, 0.085, "Entities loaded once into an EntityMap\nnothing cloned per call", ONCE)
    box(ax, Rx, 0.775, w, 0.085, "Parse policies once into a PolicySet\nAuthorizer::new() is cheap", ONCE)
    box(ax, Rx, 0.68, w, 0.085, "Entities loaded once, ancestors precomputed\nso `in` is a hash lookup", ONCE)
    ax.text(0.01, 0.625, "PER DECISION CALL", fontsize=9, color="#666")
    ax.text(0.52, 0.625, "PER DECISION CALL", fontsize=9, color="#666")
    gl = [("Authorize(ps, entities, req)\nrequest by value, Env on the stack", CALL),
          ("Per policy: closure Eval(env)\nreturns (Value, error), no per-node location", CALL),
          ("`in` walks parents on every call", CALL),
          (f"Build a Diagnostic (reasons, errors)\n{R['alloc']['go_1.9.4']['allocs']} allocations, {R['alloc']['go_1.9.4']['bytes']} B", CALL)]
    rl = [("is_authorized clones the request,\nthen the core clones it again", CALL),
          ("Per policy: p.condition() REBUILDS the\ncondition Expr from the template", HOT),
          ("Per node: partial_interpret COPIES the\nsource location onto every result", HOT),
          (f"Build a PartialResponse of Vecs with cloned\nPolicyID and annotations, then concretize()\n{R['alloc']['rust_4.15.0']['allocs']} allocations, {R['alloc']['rust_4.15.0']['bytes_kb']} KB", CALL)]
    y = 0.525
    for (gt, gc), (rt, rc) in zip(gl, rl):
        box(ax, L, y, w, 0.085, gt, gc)
        box(ax, Rx, y, w, 0.085, rt, rc)
        y -= 0.108
    ax.text(0.035, 0.045, "Orange boxes are the two steps removed in the ablation experiment. File and line references are in the README table.",
            fontsize=9.5, color="#555")
    ax.add_patch(FancyBboxPatch((0.01, 0.04), 0.014, 0.025, boxstyle="round,pad=0.002", fc=HOT, ec="#444"))
    save(fig, "08-per-call-flow.png")


if __name__ == "__main__":
    for fn in (chart_per_decision, chart_schema, chart_policies, chart_entities, chart_alloc,
               chart_ablation, chart_depth, chart_flow):
        fn()
        print("wrote", fn.__name__)
