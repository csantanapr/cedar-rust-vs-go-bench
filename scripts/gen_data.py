#!/usr/bin/env python3
"""Generate the shared inputs for both engines under data/<scenario>/.

Every scenario dir holds the SAME files that both harnesses read:
  policies.cedar  entities.json  requests.json  (schema is shared: data/substrate.cedarschema)
Scenarios:
  base    original demo policies (6) + original entities + one User (7 entities)
  e1k     base policies, 1,000 entities, nesting depth 20
  e100k   base policies, 100,000 entities, nesting depth 20
  p100    100 policies, base entities
  p1000   1000 policies, base entities
  p100e1k 100 policies, 1,000 entities (combined)
"""
import json, os, random, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "data")
DEMO = os.path.join(HERE, "..", "inputs")
DEPTH = 20

base_pol = open(os.path.join(DEMO, "policies.cedar")).read()
base_ent = json.load(open(os.path.join(DEMO, "entities.json")))


def ent(t, i, attrs=None, parents=()):
    return {"uid": {"type": t, "id": i}, "attrs": attrs or {},
            "parents": [{"type": pt, "id": pi} for pt, pi in parents]}


def base_entities():
    e = list(base_ent)
    e.append(ent("Substrate::User", "alice", {}, [("Substrate::Atespace", "team-a")]))
    return e


def scaled_entities(n):
    """base + a chain team-a <- g1 <- ... <- g20, deep actor/user at the bottom,
    then filler actors spread over the chain until n entities exist."""
    e = base_entities()
    prev = "team-a"
    for k in range(1, DEPTH + 1):
        e.append(ent("Substrate::Atespace", f"g{k}", {}, [("Substrate::Atespace", prev)]))
        prev = f"g{k}"
    e.append(ent("Substrate::Actor", "team-a/deep", {"template": "t", "tier": "trusted"},
                 [("Substrate::Atespace", f"g{DEPTH}")]))
    e.append(ent("Substrate::User", "deepuser", {}, [("Substrate::Atespace", f"g{DEPTH}")]))
    rnd = random.Random(7)
    i = 0
    while len(e) < n:
        k = rnd.randint(1, DEPTH)
        e.append(ent("Substrate::Actor", f"fill/{i}", {"template": "t", "tier": "trusted"},
                     [("Substrate::Atespace", f"g{k}")]))
        i += 1
    return e


def extra_policies(m):
    """m-6 extra policies that never match the requests (wrong resource), half of
    them with `principal in team-a` so the hierarchy check runs and is true."""
    out = [base_pol]
    for i in range(m - 6):
        grp = "team-a" if i % 2 == 0 else f"team-x{i}"
        out.append(f'@id("extra/{i}")\npermit (principal in Substrate::Atespace::"{grp}",\n'
                   f'        action == Substrate::Action::"HttpRequest",\n'
                   f'        resource == Substrate::Endpoint::"host-x{i}")\n'
                   f'when {{ context.tls && context.method == "GET" }};\n')
    return "\n".join(out)


def requests(deep):
    A = lambda a: f'Substrate::Action::"{a}"'
    r = [
        ("http_allow_P1_GET", "Substrate::Actor", "team-a/triager", "HttpRequest", "Substrate::Endpoint", "api.github.com",
         {"method": "GET", "port": 443, "path": "/repos/acme/triage", "tls": True}, "allow"),
        ("http_allow_P2_like", "Substrate::Actor", "team-a/triager", "HttpRequest", "Substrate::Endpoint", "api.github.com",
         {"method": "POST", "port": 443, "path": "/repos/acme/triage/issues/7/labels", "tls": True}, "allow"),
        ("http_deny_DELETE", "Substrate::Actor", "team-a/triager", "HttpRequest", "Substrate::Endpoint", "api.github.com",
         {"method": "DELETE", "port": 443, "path": "/repos/acme/triage", "tls": True}, "deny"),
        ("cred_allow_P3", "Substrate::Actor", "team-a/triager", "ReleaseCredential", "Substrate::Credential", "k8s.io/ns1/github-token",
         {"host": "api.github.com"}, "allow"),
        ("cred_deny_forbid_P4", "Substrate::Actor", "team-a/sketchy", "ReleaseCredential", "Substrate::Credential", "k8s.io/ns1/github-token",
         {"host": "api.github.com"}, "deny"),
        ("member_allow_P6_user_in_group", "Substrate::User", "alice", "ResumeActor", "Substrate::Actor", "team-a/triager",
         {}, "allow"),
    ]
    if deep:
        r.append(("deep_allow_P1_actor_depth21", "Substrate::Actor", "team-a/deep", "HttpRequest", "Substrate::Endpoint", "api.github.com",
                  {"method": "GET", "port": 443, "path": "/repos/acme/triage", "tls": True}, "allow"))
        r.append(("deep_allow_P6_user_depth21", "Substrate::User", "deepuser", "ResumeActor", "Substrate::Actor", "team-a/triager",
                  {}, "allow"))
    return [dict(name=n, ptype=pt, pid=pi, action=a, rtype=rt, rid=ri, context=c, expect=x)
            for n, pt, pi, a, rt, ri, c, x in r]


SCEN = {
    "base":    (6, None),
    "e1k":     (6, 1000),
    "e100k":   (6, 100000),
    "p100":    (100, None),
    "p1000":   (1000, None),
    "p100e1k": (100, 1000),
}

if os.path.isdir(DATA):
    for d in os.listdir(DATA):
        p = os.path.join(DATA, d)
        if os.path.isdir(p):
            shutil.rmtree(p)
os.makedirs(DATA, exist_ok=True)
shutil.copy(os.path.join(DEMO, "substrate.cedarschema"), os.path.join(DATA, "substrate.cedarschema"))
# one schema change vs the demo schema: Atespace may be nested (entity Atespace in [Atespace]) so the deep chain is schema-valid.
s = open(os.path.join(DATA, "substrate.cedarschema")).read()
s = s.replace("entity Atespace;", "entity Atespace in [Atespace];")
open(os.path.join(DATA, "substrate.cedarschema"), "w").write(s)

for name, (m, n) in SCEN.items():
    d = os.path.join(DATA, name)
    os.makedirs(d)
    open(os.path.join(d, "policies.cedar"), "w").write(extra_policies(m))
    ents = scaled_entities(n) if n else base_entities()
    json.dump(ents, open(os.path.join(d, "entities.json"), "w"), separators=(",", ":"))
    json.dump(requests(deep=bool(n)), open(os.path.join(d, "requests.json"), "w"), indent=1)
    print(name, "policies", m, "entities", len(ents))
