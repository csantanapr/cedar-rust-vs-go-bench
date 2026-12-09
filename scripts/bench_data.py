"""Loads the measured numbers used by make_charts.py and check_readme.py.

Two sources, both in the repo:
  docs/data/results.json      the original measurement pass
  logs/run-fresh-clone.log    an independent re-run from a fresh clone
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQS = ["http_allow_P1_GET", "http_allow_P2_like", "http_deny_DELETE",
        "cred_allow_P3", "cred_deny_forbid_P4", "member_allow_P6_user_in_group"]
ENGINES = {"cedar-go-1.9.4": "go", "cedar-policy-4.15.0": "rust415", "cedar-policy-4.11.0": "rust411"}


def results(root=ROOT):
    with open(os.path.join(root, "docs", "data", "results.json")) as f:
        return json.load(f)


def _table_after(lines, heading):
    """Rows of the markdown table that follows the last line starting with heading."""
    idx = max(i for i, l in enumerate(lines) if l.startswith(heading))
    rows = []
    for l in lines[idx + 1:]:
        if l.startswith("###"):
            break
        if l.startswith("|"):
            rows.append([c.strip() for c in l.strip().strip("|").split("|")])
    return rows


def rerun(root=ROOT):
    """Re-run numbers parsed from logs/run-fresh-clone.log (last summary in the file)."""
    with open(os.path.join(root, "logs", "run-fresh-clone.log")) as f:
        lines = f.read().splitlines()
    out = {"per_request": {}, "p2": {}, "scaling": {}, "deep": {}}
    for r in _table_after(lines, "### Base scenario: mean ns/call")[2:]:
        key = (ENGINES[r[0]], r[1])
        out["per_request"][key] = [int(x) for x in r[2:8]]
    for r in _table_after(lines, "### Base scenario, request http_allow_P2_like")[2:]:
        out["p2"][(ENGINES[r[0]], r[1])] = {"median": int(r[2]), "p99": int(r[6])}
    for r in _table_after(lines, "### Scaling")[2:]:
        out["scaling"][(ENGINES[r[0]], r[1])] = [int(x) for x in r[2:]]
    for r in _table_after(lines, "### Deep-membership")[2:]:
        out["deep"][(ENGINES[r[0]], r[1], r[2])] = [int(x) for x in r[3:5]]
    return out


def ablate_rerun(root=ROOT):
    with open(os.path.join(root, "logs", "run-ablate.log")) as f:
        lines = f.read().splitlines()
    i = max(k for k, l in enumerate(lines) if l.startswith("patch "))
    out = {}
    for l in lines[i + 1:]:
        p = l.split()
        if len(p) == 4 and p[1].isdigit():
            out[p[0]] = [int(x) for x in p[1:]]
    return out
